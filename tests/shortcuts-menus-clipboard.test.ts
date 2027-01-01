import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  ALARM_CLIPBOARD_CLEAR,
  clipboardClearSeconds,
  createClipboardManager,
  parseClipboardClearSetting,
  SESSION_CLIPBOARD_CLEAR_AT,
} from '../src/background/clipboard.js';
import { COMMAND_IDS, createCommandsManager } from '../src/background/commands.js';
import { createBackgroundController } from '../src/background/controller.js';
import { createMenusManager, MENU_IDS } from '../src/background/menus.js';
import { bytesToBase64, utf8ToBytes } from '../src/crypto/bytes.js';
import { encryptV1 } from '../src/crypto/enc-v1.js';
import { LOCAL_ACCOUNT, LOCAL_PREFS, LOCAL_SYNC_CACHE } from '../src/platform/storage-keys.js';
import type { ContextMenuClickInfo, ContextMenuCreateProps, TabInfo, WebExtApi } from '../src/platform/ext.js';
import type { StoredAccount } from '../src/types/vault.js';

const ROOT = process.cwd();

interface MockExtOptions {
  contextMenusPerm?: boolean;
  clipboardPerm?: boolean;
  withOffscreen?: boolean;
  withCommands?: boolean;
  withContextMenus?: boolean;
  activeTab?: TabInfo;
}

function createMockExt(opts: MockExtOptions = {}) {
  const local = new Map<string, unknown>();
  const session = new Map<string, unknown>();
  const alarms = new Map<string, { when?: number; delayInMinutes?: number }>();
  const createdMenus: ContextMenuCreateProps[] = [];
  const offscreenOps: string[] = [];
  const executeScriptCalls: unknown[] = [];
  const permRemovedListeners: Array<(perms: { permissions?: string[]; origins?: string[] }) => void> = [];
  const menuClickListeners: Array<(info: ContextMenuClickInfo, tab?: TabInfo) => void> = [];
  const commandListeners: Array<(command: string, tab?: TabInfo) => void> = [];

  let contextMenusPerm = opts.contextMenusPerm ?? false;
  let clipboardPerm = opts.clipboardPerm ?? false;
  let offscreenOpen = false;
  let lastOffscreenCopy: string | null = null;
  let menuRemoveCalls = 0;

  const makeStore = (map: Map<string, unknown>) => ({
    async get(keys?: string | string[] | null) {
      const out: Record<string, unknown> = {};
      if (keys == null) {
        for (const [k, v] of map) out[k] = structuredClone(v);
      } else {
        for (const k of Array.isArray(keys) ? keys : [keys]) {
          if (map.has(k)) out[k] = structuredClone(map.get(k));
        }
      }
      return out;
    },
    async set(items: Record<string, unknown>) {
      for (const [k, v] of Object.entries(items)) map.set(k, structuredClone(v));
    },
    async remove(keys: string | string[]) {
      for (const k of Array.isArray(keys) ? keys : [keys]) map.delete(k);
    },
    async clear() {
      map.clear();
    },
  });

  const ext: WebExtApi = {
    storage: { local: makeStore(local), session: makeStore(session) },
    alarms: {
      create(name, info) {
        alarms.set(name, info);
      },
      async clear(name) {
        return alarms.delete(name);
      },
      onAlarm: { addListener() {} },
    },
    permissions: {
      async contains(perms) {
        const list = perms.permissions ?? [];
        return list.every((p) =>
          p === 'contextMenus' ? contextMenusPerm : p === 'clipboardWrite' ? clipboardPerm : false,
        );
      },
      async request(perms) {
        const list = perms.permissions ?? [];
        return list.every((p) =>
          p === 'contextMenus' ? contextMenusPerm : p === 'clipboardWrite' ? clipboardPerm : false,
        );
      },
      onRemoved: {
        addListener(cb) {
          permRemovedListeners.push(cb);
        },
      },
    },
    tabs: {
      async query() {
        return opts.activeTab ? [opts.activeTab] : [];
      },
      async get() {
        return opts.activeTab ?? { id: 1, url: 'https://login.example.test/' };
      },
    },
    scripting: {
      async executeScript(injection) {
        executeScriptCalls.push(injection);
        return [{ result: undefined }];
      },
    },
    runtime: {
      id: 'mock-ext-id',
      getURL: (p) => `chrome-extension://mock-ext-id/${p}`,
      async getContexts() {
        return offscreenOpen ? [{ contextType: 'OFFSCREEN_DOCUMENT' }] : [];
      },
      async sendMessage<T = unknown>(msg: unknown): Promise<T> {
        const m = msg as { target?: string; type?: string; text?: string };
        if (m?.target === 'offscreen' && m.type === 'clipboardWrite') {
          lastOffscreenCopy = m.text ?? null;
          offscreenOps.push(`write:${m.text === '' ? 'EMPTY' : 'NONEMPTY'}`);
          return { ok: true } as T;
        }
        return undefined as T;
      },
      onMessage: { addListener() {} },
    },
  };

  if (opts.withContextMenus !== false) {
    ext.contextMenus = {
      create(props) {
        createdMenus.push(props);
        return props.id;
      },
      async removeAll() {
        menuRemoveCalls++;
        createdMenus.length = 0;
      },
      onClicked: {
        addListener(cb) {
          menuClickListeners.push(cb);
        },
      },
    };
  }

  if (opts.withCommands !== false) {
    ext.commands = {
      async getAll() {
        return [
          { name: COMMAND_IDS.autofillLogin, description: 'Autofill', shortcut: 'Ctrl+Shift+L' },
          { name: COMMAND_IDS.lockVault, description: 'Lock', shortcut: 'Alt+Shift+K' },
          { name: COMMAND_IDS.copyTotp, description: 'Copy 2FA', shortcut: 'Alt+Shift+T' },
          { name: COMMAND_IDS.generatePassword, description: 'Generate', shortcut: 'Alt+Shift+G' },
          { name: 'unrelated-cmd', description: 'Ignore', shortcut: 'Ctrl+Shift+Z' },
        ];
      },
      onCommand: {
        addListener(cb) {
          commandListeners.push(cb);
        },
      },
    };
  }

  if (opts.withOffscreen) {
    ext.offscreen = {
      async createDocument() {
        offscreenOpen = true;
        offscreenOps.push('create');
      },
      async closeDocument() {
        offscreenOpen = false;
        offscreenOps.push('close');
      },
    };
  }

  return {
    ext,
    local,
    session,
    alarms,
    createdMenus,
    offscreenOps,
    executeScriptCalls,
    getLastOffscreenCopy: () => lastOffscreenCopy,
    getMenuRemoveCalls: () => menuRemoveCalls,
    setContextMenusPerm(v: boolean) {
      contextMenusPerm = v;
    },
    setClipboardPerm(v: boolean) {
      clipboardPerm = v;
    },
    emitPermissionRemoved(perms: string[]) {
      for (const cb of permRemovedListeners) cb({ permissions: perms });
    },
    emitCommand(cmd: string) {
      for (const cb of commandListeners) cb(cmd);
    },
  };
}

async function seedUnlockedAccount(mock: ReturnType<typeof createMockExt>, now: number) {
  const userKey = crypto.getRandomValues(new Uint8Array(64));
  const encName = await encryptV1(utf8ToBytes('Demo Site'), userKey);
  const encUser = await encryptV1(utf8ToBytes('user@example.test'), userKey);
  const encPass = await encryptV1(utf8ToBytes('demo-secret-not-real-123!'), userKey);
  const encUri = await encryptV1(utf8ToBytes('https://login.example.test/signin'), userKey);
  const encTotp = await encryptV1(utf8ToBytes('JBSWY3DPEHPK3PXP'), userKey);
  const account: StoredAccount = {
    serverUrl: 'https://vault.example.test',
    email: 'owner@example.test',
    kdf: { kdf: 0, iterations: 600000 },
    wrappedUserKey: 'mock-wrapped',
    deviceId: 'dev-1',
    encryptedRefreshToken: null,
  };
  await mock.ext.storage.local.set({
    [LOCAL_ACCOUNT]: account,
    [LOCAL_SYNC_CACHE]: {
      syncedAt: now,
      ciphers: [
        {
          id: 'item-1',
          type: 1,
          name: encName,
          login: {
            username: encUser,
            password: encPass,
            totp: encTotp,
            uris: [{ uri: encUri, match: 0 }],
          },
        },
      ],
    },
  });
  await mock.ext.storage.session.set({
    userKeyB64: bytesToBase64(userKey),
    userKeyVersion: 1,
    accessToken: null,
    lockAt: now + 60_000,
    stayDuration: '12h',
  });
}

describe('T1 #3 optional contextMenus', () => {
  it('refuses creating menus without permission, when disabled, or when locked', async () => {
    const mock = createMockExt({ contextMenusPerm: false });
    const menus = createMenusManager(mock.ext, {
      isUnlocked: () => true,
      onPermissionRemoved: () => {},
      fillActiveTab: async () => {},
      copyFromActiveTab: async () => {},
      generateAndCopy: async () => {},
    });

    assert.equal(await menus.sync({ enabled: true, unlocked: true }), false);
    assert.equal(mock.createdMenus.length, 0);

    mock.setContextMenusPerm(true);
    assert.equal(await menus.sync({ enabled: false, unlocked: true }), false);
    assert.equal(await menus.sync({ enabled: true, unlocked: false }), false);
    assert.equal(mock.createdMenus.length, 0);
  });

  it('creates non-secret menu items when enabled/permitted/unlocked and dispatches clicks safely', async () => {
    const mock = createMockExt({ contextMenusPerm: true });
    const calls: string[] = [];
    let unlocked = true;
    const menus = createMenusManager(mock.ext, {
      isUnlocked: () => unlocked,
      onPermissionRemoved: () => { calls.push('permRemoved'); },
      fillActiveTab: async () => calls.push('fill'),
      copyFromActiveTab: async (_tab, kind) => calls.push(`copy:${kind}`),
      generateAndCopy: async () => calls.push('gen'),
    });

    assert.equal(await menus.sync({ enabled: true, unlocked: true }), true);
    assert.equal(mock.createdMenus.length, 6);
    for (const item of mock.createdMenus) {
      assert.doesNotMatch(item.id, /password=|secret|totp=/i);
      assert.doesNotMatch(item.title, /demo-secret|JBSWY/i);
    }

    assert.equal(await menus.handleClick({ menuItemId: MENU_IDS.fillLogin }), true);
    assert.equal(await menus.handleClick({ menuItemId: MENU_IDS.copyUser }), true);
    assert.equal(await menus.handleClick({ menuItemId: MENU_IDS.copyPass }), true);
    assert.equal(await menus.handleClick({ menuItemId: MENU_IDS.copyTotp }), true);
    assert.equal(await menus.handleClick({ menuItemId: MENU_IDS.genPass }), true);
    assert.deepEqual(calls, ['fill', 'copy:username', 'copy:password', 'copy:totp', 'gen']);

    unlocked = false;
    assert.equal(await menus.handleClick({ menuItemId: MENU_IDS.copyPass }), false);
    assert.equal(mock.createdMenus.length, 0);

    mock.emitPermissionRemoved(['contextMenus']);
    assert.equal(calls.at(-1), 'permRemoved');
  });
});

describe('T1 #4 keyboard commands', () => {
  it('refuses secret commands when locked, always allows lock-vault, and filters shortcuts', async () => {
    const mock = createMockExt({ withCommands: true });
    const calls: string[] = [];
    let unlocked = false;
    const commands = createCommandsManager(mock.ext, {
      isUnlocked: () => unlocked,
      lockVault: async () => calls.push('lock'),
      autofillActiveTab: async () => calls.push('fill'),
      copyActiveTabTotp: async () => calls.push('totp'),
      generateAndCopy: async () => calls.push('gen'),
    });

    assert.deepEqual(await commands.handleCommand(COMMAND_IDS.autofillLogin), { ok: false, reason: 'locked' });
    assert.deepEqual(await commands.handleCommand(COMMAND_IDS.copyTotp), { ok: false, reason: 'locked' });
    assert.deepEqual(await commands.handleCommand(COMMAND_IDS.generatePassword), { ok: false, reason: 'locked' });
    assert.deepEqual(await commands.handleCommand(COMMAND_IDS.lockVault), { ok: true, command: 'lock-vault' });
    assert.deepEqual(await commands.handleCommand('does-not-exist'), { ok: false, reason: 'unknown' });
    assert.deepEqual(calls, ['lock']);

    unlocked = true;
    assert.deepEqual(await commands.handleCommand(COMMAND_IDS.autofillLogin), { ok: true, command: 'autofill-login' });
    assert.deepEqual(await commands.handleCommand(COMMAND_IDS.copyTotp), { ok: true, command: 'copy-totp' });
    assert.deepEqual(await commands.handleCommand(COMMAND_IDS.generatePassword), { ok: true, command: 'generate-password' });
    assert.deepEqual(calls, ['lock', 'fill', 'totp', 'gen']);

    const list = await commands.listShortcuts();
    assert.equal(list.length, 4);
    assert.equal(list.some((s) => s.name === 'unrelated-cmd'), false);
  });
});

describe('T1 #5 clipboard helper and opt-in auto-clear', () => {
  it('parses settings strictly and writes via Chrome offscreen document closing immediately', async () => {
    assert.equal(parseClipboardClearSetting(undefined), 'off');
    assert.equal(parseClipboardClearSetting('bogus'), 'off');
    assert.equal(parseClipboardClearSetting('30s'), '30s');
    assert.equal(clipboardClearSeconds('120s'), 120);

    const mock = createMockExt({ withOffscreen: true });
    const clip = createClipboardManager(mock.ext, { now: () => 1000 });
    assert.equal(await clip.write('fake-token-for-test'), true);
    assert.equal(mock.getLastOffscreenCopy(), 'fake-token-for-test');
    assert.deepEqual(mock.offscreenOps, ['create', 'write:NONEMPTY', 'close']);
  });

  it('uses navigator.clipboard fallback on Firefox without offscreen', async () => {
    const written: string[] = [];
    const origNav = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
    Object.defineProperty(globalThis, 'navigator', {
      configurable: true,
      value: {
        clipboard: {
          async writeText(s: string) {
            written.push(s);
          },
        },
      },
    });
    try {
      const mock = createMockExt({ withOffscreen: false });
      const clip = createClipboardManager(mock.ext, { now: () => 1000 });
      assert.equal(await clip.write('fx-sample'), true);
      assert.deepEqual(written, ['fx-sample']);
    } finally {
      if (origNav) Object.defineProperty(globalThis, 'navigator', origNav);
      else delete (globalThis as { navigator?: unknown }).navigator;
    }
  });

  it('arms alarm + numeric-only session marker, clears on alarm, and respects cancelClear / off', async () => {
    const writes: string[] = [];
    const mock = createMockExt();
    const clip = createClipboardManager(mock.ext, {
      now: () => 5000,
      writeDirect: async (text) => {
        writes.push(text);
        return true;
      },
    });

    // When never armed, clearIfArmed does NOT touch user's clipboard.
    assert.equal(await clip.clearIfArmed(), false);
    assert.deepEqual(writes, []);

    await clip.scheduleClear(30);
    assert.equal(mock.alarms.has(ALARM_CLIPBOARD_CLEAR), true);
    assert.equal(mock.session.get(SESSION_CLIPBOARD_CLEAR_AT), 35_000);
    assert.equal(await clip.hasPendingClear(), true);

    // Unrelated alarm does nothing.
    assert.equal(await clip.handleAlarm('other-alarm'), false);
    assert.deepEqual(writes, []);

    // Armed alarm overwrites clipboard with empty string and removes marker.
    assert.equal(await clip.handleAlarm(ALARM_CLIPBOARD_CLEAR), true);
    assert.deepEqual(writes, ['']);
    assert.equal(mock.session.has(SESSION_CLIPBOARD_CLEAR_AT), false);

    // Cancel disarms pending clear.
    await clip.scheduleClear(60);
    await clip.cancelClear();
    assert.equal(await clip.hasPendingClear(), false);
    assert.equal(await clip.handleAlarm(ALARM_CLIPBOARD_CLEAR), false);
    assert.deepEqual(writes, ['']);
  });
});

describe('controller integration for Wave 2A', () => {
  it('gates contextMenus on live permission, clears pref on revoke, and copies generated pw without page DOM', async () => {
    const now = Date.now();
    const mock = createMockExt({
      contextMenusPerm: false,
      withOffscreen: true,
      activeTab: { id: 7, url: 'https://login.example.test/' },
    });
    await seedUnlockedAccount(mock, now);
    const ctrl = createBackgroundController(mock.ext, undefined, {
      now: () => now,
      generate: async () => ({ ok: true, value: 'GenPass-Example-99!' }),
    });

    const denied = await ctrl.handleMessage({ type: 'setContextMenus', enabled: true });
    assert.equal(denied.ok, false);

    mock.setContextMenusPerm(true);
    const enabled = await ctrl.handleMessage({ type: 'setContextMenus', enabled: true });
    assert.equal(enabled.ok, true);
    assert.equal(enabled.state?.contextMenusEnabled, true);
    assert.equal(mock.createdMenus.length, 6);

    // Silent revocation gates snapshot.
    mock.setContextMenusPerm(false);
    const afterSilent = await ctrl.handleMessage({ type: 'getState' });
    assert.equal(afterSilent.state?.contextMenusEnabled, false);

    // onRemoved clears stored pref and removes menus.
    mock.setContextMenusPerm(true);
    await ctrl.handleMessage({ type: 'setContextMenus', enabled: true });
    mock.emitPermissionRemoved(['contextMenus']);
    await new Promise((r) => setTimeout(r, 15));
    const savedPrefs = mock.local.get(LOCAL_PREFS) as { contextMenusEnabled?: boolean } | undefined;
    assert.equal(savedPrefs?.contextMenusEnabled, false);

    // Set clipboard auto-clear and run generate-password command.
    const invalidClear = await ctrl.handleMessage({
      type: 'setClipboardSettings',
      clipboardClear: '999s' as '30s',
    });
    assert.equal(invalidClear.ok, false);
    const setClip = await ctrl.handleMessage({
      type: 'setClipboardSettings',
      autoCopyTotp: true,
      clipboardClear: '30s',
    });
    assert.equal(setClip.ok, true);
    assert.equal(setClip.state?.autoCopyTotp, true);
    assert.equal(setClip.state?.clipboardClear, '30s');

    const genRes = await ctrl.handleCommand(COMMAND_IDS.generatePassword);
    assert.deepEqual(genRes, { ok: true, command: 'generate-password' });
    assert.equal(mock.getLastOffscreenCopy(), 'GenPass-Example-99!');
    assert.equal(mock.executeScriptCalls.length, 0, 'generate-password must not touch page DOM');
    assert.equal(mock.alarms.has(ALARM_CLIPBOARD_CLEAR), true);

    // Locking clears armed clipboard and removes menus.
    await ctrl.handleMessage({ type: 'lock' });
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(mock.getLastOffscreenCopy(), '');
    assert.equal(mock.createdMenus.length, 0);
  });

  it('handles cold-SW wake command & context-menu click before syncMenus() resolves without removeAll()', async () => {
    const now = Date.now();
    const mock = createMockExt({
      contextMenusPerm: true,
      withOffscreen: true,
      activeTab: { id: 7, url: 'https://login.example.test/' },
    });
    await seedUnlockedAccount(mock, now);
    const ctrl = createBackgroundController(mock.ext, undefined, {
      now: () => now,
      generate: async () => ({ ok: true, value: 'ColdWake-Example-42!' }),
    });
    ctrl.attachMenus();
    ctrl.attachCommands();

    // Cold wake: do NOT call syncMenus() or getState() first.
    const cmdRes = await ctrl.handleCommand(COMMAND_IDS.generatePassword);
    assert.deepEqual(cmdRes, { ok: true, command: 'generate-password' });
    assert.equal(mock.getLastOffscreenCopy(), 'ColdWake-Example-42!');

    const clickOk = await ctrl.handleMenuClick({ menuItemId: MENU_IDS.genPass });
    assert.equal(clickOk, true);
    assert.equal(mock.getMenuRemoveCalls(), 0, 'unlocked wake click must not call removeAll()');
  });

  it('clears armed clipboard on sign-out after SW restart before session.clear() wipes marker', async () => {
    const now = Date.now();
    const mock = createMockExt({ withOffscreen: true });
    await seedUnlockedAccount(mock, now);
    // Simulate a previous SW arming clipboard clear before restarting.
    mock.session.set(SESSION_CLIPBOARD_CLEAR_AT, now + 30_000);
    const ctrl = createBackgroundController(mock.ext, undefined, { now: () => now });

    await ctrl.handleMessage({ type: 'signOut' });
    assert.equal(mock.getLastOffscreenCopy(), '');
    assert.equal(mock.session.has(SESSION_CLIPBOARD_CLEAR_AT), false);
  });

  it('offscreen empty-string copy installs one-shot copy listener setting text/plain to empty string', async () => {
    const offscreenSrc = fs.readFileSync(path.join(ROOT, 'src', 'offscreen', 'clipboard.ts'), 'utf8');
    let listener: ((message: unknown, sender: { id?: string; tab?: unknown }, sendResponse: (r: { ok: boolean }) => void) => boolean) | null = null;
    const docListeners = new Map<string, Array<(e: unknown) => void>>();
    const appended: Array<{ value: string; removed: boolean; setAttribute(): void; focus(): void; select(): void; setSelectionRange(): void; remove(): void; style: Record<string, string> }> = [];
    const setDataCalls: Array<[string, string]> = [];
    let prevented = false;
    let execSawNonEmptyValue = false;

    const origChrome = (globalThis as Record<string, unknown>).chrome;
    const origDocument = (globalThis as Record<string, unknown>).document;
    (globalThis as Record<string, unknown>).chrome = {
      runtime: {
        id: 'test-id',
        onMessage: {
          addListener(cb: typeof listener) {
            listener = cb;
          },
        },
      },
    };
    (globalThis as Record<string, unknown>).document = {
      body: {
        appendChild(el: (typeof appended)[number]) {
          appended.push(el);
        },
      },
      createElement() {
        const el = {
          value: '',
          removed: false,
          style: {},
          setAttribute() {},
          focus() {},
          select() {},
          setSelectionRange() {},
          remove() {
            el.removed = true;
          },
        };
        return el;
      },
      addEventListener(name: string, cb: (e: unknown) => void) {
        const list = docListeners.get(name) ?? [];
        list.push(cb);
        docListeners.set(name, list);
      },
      removeEventListener(name: string, cb: (e: unknown) => void) {
        const list = docListeners.get(name) ?? [];
        docListeners.set(name, list.filter((fn) => fn !== cb));
      },
      execCommand(cmd: string) {
        assert.equal(cmd, 'copy');
        const el = appended.at(-1)!;
        execSawNonEmptyValue = el.value.length > 0;
        for (const cb of docListeners.get('copy') ?? []) {
          cb({
            clipboardData: {
              setData(type: string, val: string) {
                setDataCalls.push([type, val]);
              },
            },
            preventDefault() {
              prevented = true;
            },
          });
        }
        return true;
      },
    };
    try {
      // Load the compiled offscreen script logic dynamically via Function after stripping TS annotations.
      const compiled = fs.readFileSync(path.join(ROOT, 'dist', 'chrome', 'offscreen.js'), 'utf8');
      assert.ok(offscreenSrc.includes("setData('text/plain', '')"));
      new Function(compiled)();
      type MsgListener = (message: unknown, sender: { id?: string; tab?: unknown }, sendResponse: (r: { ok: boolean }) => void) => boolean;
      const captured = listener as MsgListener | null;
      assert.ok(captured !== null);
      let okVal: boolean | undefined;
      captured(
        { target: 'offscreen', type: 'clipboardWrite', text: '' },
        { id: 'test-id' },
        (res: { ok: boolean }) => {
          okVal = res.ok;
        },
      );
      assert.equal(okVal, true);
      assert.equal(execSawNonEmptyValue, true, 'must select placeholder so Chromium fires copy');
      assert.deepEqual(setDataCalls, [['text/plain', '']]);
      assert.equal(prevented, true);
      assert.equal((docListeners.get('copy') ?? []).length, 0, 'copy listener must be removed');
      assert.equal(appended.at(-1)?.value, '', 'textarea value must be zeroed');
      assert.equal(appended.at(-1)?.removed, true, 'textarea must be removed');
    } finally {
      if (origChrome === undefined) delete (globalThis as Record<string, unknown>).chrome;
      else (globalThis as Record<string, unknown>).chrome = origChrome;
      if (origDocument === undefined) delete (globalThis as Record<string, unknown>).document;
      else (globalThis as Record<string, unknown>).document = origDocument;
    }
  });
});

describe('manifest & Settings accessibility checks', () => {
  it('keeps contextMenus & clipboardWrite optional, offscreen Chrome-only, zero clipboardRead, and <=4 suggested commands', () => {
    const buildSrc = fs.readFileSync(path.join(ROOT, 'scripts', 'build.mjs'), 'utf8');
    assert.match(buildSrc, /optional_permissions:\s*\['idle',\s*'contextMenus',\s*'clipboardWrite'\]/);
    assert.doesNotMatch(buildSrc, /'clipboardRead'/);
    assert.match(buildSrc, /target === 'chrome'[\s\S]*?'offscreen'/);
    assert.doesNotMatch(buildSrc, /:\s*\['storage',\s*'unlimitedStorage',\s*'alarms',\s*'activeTab',\s*'scripting',\s*'offscreen'\]/);

    const suggestedMatches = [...buildSrc.matchAll(/suggested_key:/g)];
    assert.ok(suggestedMatches.length <= 4, `Expected <= 4 suggested_key entries, got ${suggestedMatches.length}`);
  });

  it('provides explicit <label for="..."> on every new Settings control and keeps #stay Settings-only', () => {
    const popupSrc = fs.readFileSync(path.join(ROOT, 'src', 'popup', 'index.ts'), 'utf8');
    assert.equal([...popupSrc.matchAll(/\$\{staySelect\(/g)].length, 1);
    for (const id of ['context-menus-enabled', 'auto-copy-totp', 'clipboard-clear']) {
      assert.match(
        popupSrc,
        new RegExp(`<label[^>]*for="${id}"[^>]*>`),
        `#${id} must have an explicit <label for="${id}">`,
      );
      assert.match(
        popupSrc,
        new RegExp(`id="${id}"`),
        `#${id} control must exist in Settings`,
      );
    }
    assert.match(popupSrc, /Customize in browser shortcuts/);
    assert.match(popupSrc, /margin-left:-10px[^>]*data-act="openShortcuts"/);
    const bgIndexSrc = fs.readFileSync(path.join(ROOT, 'src', 'background', 'index.ts'), 'utf8');
    assert.match(bgIndexSrc, /controller\.attachMenus\(\);/);
    assert.match(bgIndexSrc, /controller\.attachCommands\(\);/);
  });
});
