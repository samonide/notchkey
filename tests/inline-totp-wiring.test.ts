import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { createBackgroundController } from '../src/background/controller.js';
import { bytesToBase64, randomBytes } from '../src/crypto/bytes.js';
import { encryptV1 } from '../src/crypto/enc-v1.js';
import { computeTotp } from '../src/crypto/totp.js';
import type { OtpPageArgs } from '../src/fill/page.js';
import type { ExtPort, ExtSender, WebExtApi } from '../src/platform/ext.js';
import {
  LOCAL_ACCOUNT,
  LOCAL_INLINE_SETTINGS,
  LOCAL_SYNC_CACHE,
} from '../src/platform/storage-keys.js';
import { INLINE_PORT } from '../src/types/inline.js';
import type { StoredAccount } from '../src/types/vault.js';

const ROOT = process.cwd();
const BASE = 'https://vault.example.test';
const PAGE_URL = 'https://app.example.test/2fa';
const PAGE_ORIGIN = 'https://app.example.test';
const TOTP_SECRET = 'JBSWY3DPEHPK3PXP';
const FIXED_NOW = Date.now();

const assets = {
  wasmBytes: fs.readFileSync(path.join(ROOT, 'out/core/notchkey_core.wasm')),
  pslBytes: new Uint8Array(fs.readFileSync(path.join(ROOT, 'out/core/psl.bin'))),
};

async function waitFor<T>(
  check: () => T | undefined | false,
  label: string,
  timeoutMs = 5000,
): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const val = check();
    if (val) return val;
    await new Promise((r) => setTimeout(r, 1));
  }
  throw new Error(`Timed out waiting for ${label} after ${timeoutMs}ms`);
}

const waitForMsg = (
  port: { sent: Array<Record<string, unknown>> },
  pred: (m: Record<string, unknown>) => boolean,
  label: string,
) => waitFor(() => port.sent.find(pred), label);

interface ExecCall {
  target: { tabId: number; allFrames?: boolean };
  world?: 'ISOLATED' | 'MAIN';
  injectImmediately?: boolean;
  args: [OtpPageArgs];
}

function makeMockExt(opts?: {
  tabUrl?: string;
  tabActive?: boolean;
  onExecuteScript?: (call: ExecCall) => Promise<Array<{ result?: unknown }>>;
}) {
  const local = new Map<string, unknown>();
  const session = new Map<string, unknown>();
  const execCalls: ExecCall[] = [];
  let tabUrl = opts?.tabUrl ?? PAGE_URL;
  let tabActive = opts?.tabActive ?? true;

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
    alarms: { create() {}, async clear() { return true; }, onAlarm: { addListener() {} } },
    permissions: {
      async contains() { return true; },
      async request() { return true; },
      onRemoved: { addListener() {} },
    },
    tabs: {
      async query() {
        return [{ id: 1, url: tabUrl, active: tabActive, windowId: 1 }];
      },
      async get(tabId: number) {
        return { id: tabId, url: tabUrl, active: tabActive, windowId: 1 };
      },
      onRemoved: { addListener() {} },
    },
    scripting: {
      async executeScript(injection) {
        const call: ExecCall = {
          target: injection.target,
          world: injection.world,
          injectImmediately: injection.injectImmediately,
          args: injection.args as unknown as [OtpPageArgs],
        };
        execCalls.push(call);
        if (opts?.onExecuteScript) {
          return opts.onExecuteScript(call);
        }
        const arg = call.args[0];
        if (arg?.mode === 'lookOtp') {
          return [{ result: { ok: true, kind: 'single', count: 1 } }];
        }
        if (arg?.mode === 'fillOtp') {
          return [{ result: { ok: true, kind: 'single', count: 1 } }];
        }
        return [{ result: undefined }];
      },
      async registerContentScripts() {},
      async unregisterContentScripts() {},
      async getRegisteredContentScripts() { return []; },
    },
    runtime: {
      id: 'ext-test-id',
      getURL: (p) => `chrome-extension://ext-test-id/${p}`,
      async sendMessage<T = unknown>() { return undefined as T; },
      onMessage: { addListener() {} },
    },
  };

  return {
    ext,
    local,
    session,
    execCalls,
    setTabUrl(next: string) { tabUrl = next; },
    setTabActive(next: boolean) { tabActive = next; },
  };
}

function makeMockPort(senderOverrides?: Partial<ExtSender>) {
  const sent: Array<Record<string, unknown>> = [];
  const msgListeners: Array<(msg: unknown) => void> = [];
  const disconnectListeners: Array<() => void> = [];
  let disconnected = false;
  const sender: ExtSender = {
    id: 'ext-test-id',
    frameId: 0,
    url: PAGE_URL,
    origin: PAGE_ORIGIN,
    tab: { id: 1, url: PAGE_URL, active: true },
    ...senderOverrides,
  };
  const port: ExtPort = {
    name: INLINE_PORT,
    sender,
    postMessage(msg: unknown) {
      sent.push(msg as Record<string, unknown>);
    },
    disconnect() {
      disconnected = true;
      for (const cb of disconnectListeners) cb();
    },
    onMessage: {
      addListener(cb) {
        msgListeners.push(cb);
      },
    },
    onDisconnect: {
      addListener(cb) {
        disconnectListeners.push(cb);
      },
    },
  };
  return {
    port,
    sent,
    isDisconnected: () => disconnected,
    emit(msg: unknown) {
      for (const cb of msgListeners) cb(msg);
    },
  };
}

async function makeEncryptedLoginCipher(
  userKey: Uint8Array,
  opts: {
    id: string;
    name: string;
    username: string;
    uri: string;
    totp?: string;
    reprompt?: number;
  },
) {
  const enc = (s: string) => encryptV1(new TextEncoder().encode(s), userKey);
  return {
    id: opts.id,
    type: 1,
    reprompt: opts.reprompt ?? 0,
    favorite: false,
    name: await enc(opts.name),
    login: {
      username: await enc(opts.username),
      password: await enc('pw-value-1'),
      ...(opts.totp !== undefined ? { totp: await enc(opts.totp) } : {}),
      uris: [{ uri: await enc(opts.uri), match: 0 }],
    },
  };
}

async function seedUnlocked(
  mock: ReturnType<typeof makeMockExt>,
  ciphers: Array<Record<string, unknown>>,
) {
  const userKey = randomBytes(64);
  const account: StoredAccount = {
    serverUrl: BASE,
    email: 'user@example.test',
    kdf: { kdf: 0, iterations: 600_000 },
    wrappedUserKey: 'mock-wrapped',
    deviceId: 'dev-1',
    encryptedRefreshToken: null,
  };
  await mock.ext.storage.local.set({
    [LOCAL_ACCOUNT]: account,
    [LOCAL_INLINE_SETTINGS]: { enabled: true, honorBwIgnore: false },
    [LOCAL_SYNC_CACHE]: { syncedAt: FIXED_NOW, ciphers },
  });
  await mock.ext.storage.session.set({
    userKeyB64: bytesToBase64(userKey),
    userKeyVersion: 1,
    accessToken: 'tok-1',
    lockAt: FIXED_NOW + 60_000,
    stayDuration: '12h',
  });
  return userKey;
}

describe('inline hasTotp and fillTotp controller wiring', () => {
  it('exposes hasTotp on menu metadata without leaking raw secret or TOTP code', async () => {
    const mock = makeMockExt();
    const userKey = randomBytes(64);
    const withTotp = await makeEncryptedLoginCipher(userKey, {
      id: 'item-totp',
      name: 'Example 2FA',
      username: 'alice@example.test',
      uri: PAGE_URL,
      totp: TOTP_SECRET,
    });
    const plain = await makeEncryptedLoginCipher(userKey, {
      id: 'item-plain',
      name: 'Example Plain',
      username: 'bob@example.test',
      uri: PAGE_URL,
    });
    await mock.ext.storage.local.set({
      [LOCAL_ACCOUNT]: {
        serverUrl: BASE,
        email: 'user@example.test',
        kdf: { kdf: 0, iterations: 600_000 },
        wrappedUserKey: 'mock-wrapped',
        deviceId: 'dev-1',
        encryptedRefreshToken: null,
      },
      [LOCAL_INLINE_SETTINGS]: { enabled: true, honorBwIgnore: false },
      [LOCAL_SYNC_CACHE]: { syncedAt: FIXED_NOW, ciphers: [withTotp, plain] },
    });
    await mock.ext.storage.session.set({
      userKeyB64: bytesToBase64(userKey),
      userKeyVersion: 1,
      accessToken: 'tok-1',
      lockAt: FIXED_NOW + 60_000,
      stayDuration: '12h',
    });

    const expectedTotp = await computeTotp(TOTP_SECRET, FIXED_NOW);
    assert.equal(expectedTotp.ok, true);

    const ctrl = createBackgroundController(mock.ext, undefined, {
      coreAssetLoader: async () => assets,
      now: () => FIXED_NOW,
    });
    const port = makeMockPort();
    ctrl.handleInlinePort(port.port);
    port.emit({ t: 'hello', docId: 'd1', origin: PAGE_ORIGIN });
    await waitForMsg(port, (m) => m.t === 'state', 'initial state');

    port.emit({
      t: 'openMenu',
      docId: 'd1',
      formNonce: 'n1',
      origin: PAGE_ORIGIN,
      requestId: 'r-user',
      fieldKind: 'username',
    });
    const userMenu = await waitForMsg(
      port,
      (m) => m.t === 'menu' && m.requestId === 'r-user',
      'menu r-user',
    );
    const userItems = userMenu.items as Array<Record<string, unknown>>;
    assert.equal(userItems.length, 2);
    assert.equal(userItems.find((i) => i.itemId === 'item-totp')?.hasTotp, true);
    assert.equal(userItems.find((i) => i.itemId === 'item-plain')?.hasTotp, undefined);
    const userSerialized = JSON.stringify(userMenu);
    assert.equal(userSerialized.includes(TOTP_SECRET), false);
    if (expectedTotp.ok) {
      assert.equal(userSerialized.includes(expectedTotp.code), false);
    }

    port.emit({
      t: 'openMenu',
      docId: 'd1',
      formNonce: 'n1',
      origin: PAGE_ORIGIN,
      requestId: 'r-otp',
      fieldKind: 'otp',
    });
    const otpMenu = await waitForMsg(
      port,
      (m) => m.t === 'menu' && m.requestId === 'r-otp',
      'menu r-otp',
    );
    const otpItems = otpMenu.items as Array<Record<string, unknown>>;
    assert.equal(otpItems.length, 1);
    assert.equal(otpItems[0]?.itemId, 'item-totp');
    assert.equal(otpItems[0]?.hasTotp, true);
    assert.equal(mock.execCalls.length, 0);
  });

  it('fills a live on-demand TOTP code into isolated world top frame without echoing code', async () => {
    const mock = makeMockExt();
    const userKey = await seedUnlocked(mock, []);
    const withTotp = await makeEncryptedLoginCipher(userKey, {
      id: 'item-totp',
      name: 'Example 2FA',
      username: 'alice@example.test',
      uri: PAGE_URL,
      totp: TOTP_SECRET,
    });
    await mock.ext.storage.local.set({
      [LOCAL_SYNC_CACHE]: { syncedAt: FIXED_NOW, ciphers: [withTotp] },
    });

    const expectedTotp = await computeTotp(TOTP_SECRET, FIXED_NOW);
    assert.equal(expectedTotp.ok, true);

    const ctrl = createBackgroundController(mock.ext, undefined, {
      coreAssetLoader: async () => assets,
      now: () => FIXED_NOW,
    });
    const port = makeMockPort();
    ctrl.handleInlinePort(port.port);
    port.emit({ t: 'hello', docId: 'd1', origin: PAGE_ORIGIN });
    await waitForMsg(port, (m) => m.t === 'state', 'initial state');
    port.emit({
      t: 'openMenu',
      docId: 'd1',
      formNonce: 'n1',
      origin: PAGE_ORIGIN,
      requestId: 'r-otp',
      fieldKind: 'otp',
    });
    await waitForMsg(port, (m) => m.t === 'menu' && m.requestId === 'r-otp', 'menu r-otp');
    port.emit({ t: 'fillTotp', docId: 'd1', requestId: 'r-otp', itemId: 'item-totp' });
    const result = await waitForMsg(
      port,
      (m) => m.t === 'result' && m.requestId === 'r-otp',
      'result r-otp',
    );

    assert.equal(mock.execCalls.length, 2);
    const [lookCall, fillCall] = mock.execCalls;
    assert.deepEqual(lookCall?.target, { tabId: 1, allFrames: false });
    assert.equal(lookCall?.world, 'ISOLATED');
    assert.equal(lookCall?.injectImmediately, true);
    assert.deepEqual(lookCall?.args[0], { mode: 'lookOtp' });

    assert.deepEqual(fillCall?.target, { tabId: 1, allFrames: false });
    assert.equal(fillCall?.world, 'ISOLATED');
    assert.equal(fillCall?.injectImmediately, true);
    assert.equal(fillCall?.args[0]?.mode, 'fillOtp');
    if (fillCall?.args[0]?.mode === 'fillOtp' && expectedTotp.ok) {
      assert.equal(fillCall.args[0].code, expectedTotp.code);
    }

    assert.deepEqual(result, {
      t: 'result',
      requestId: 'r-otp',
      kind: 'filled',
      code: 'totp_filled',
    });
    const serialized = JSON.stringify(result);
    assert.equal(serialized.includes(TOTP_SECRET), false);
    if (expectedTotp.ok) {
      assert.equal(serialized.includes(expectedTotp.code), false);
    }
  });

  it('fails closed when locked and rejects missing TOTP secrets', async () => {
    const mock = makeMockExt();
    const userKey = await seedUnlocked(mock, []);
    const withTotp = await makeEncryptedLoginCipher(userKey, {
      id: 'item-totp',
      name: 'Example 2FA',
      username: 'alice@example.test',
      uri: PAGE_URL,
      totp: TOTP_SECRET,
    });
    const withoutTotp = await makeEncryptedLoginCipher(userKey, {
      id: 'item-totp',
      name: 'Example 2FA',
      username: 'alice@example.test',
      uri: PAGE_URL,
    });
    await mock.ext.storage.local.set({
      [LOCAL_SYNC_CACHE]: { syncedAt: FIXED_NOW, ciphers: [withTotp] },
    });

    const ctrl = createBackgroundController(mock.ext, undefined, {
      coreAssetLoader: async () => assets,
      now: () => FIXED_NOW,
    });
    const port = makeMockPort();
    ctrl.handleInlinePort(port.port);
    port.emit({ t: 'hello', docId: 'd1', origin: PAGE_ORIGIN });
    await waitForMsg(port, (m) => m.t === 'state', 'initial state');

    // Missing TOTP secret by the time fillTotp executes.
    port.emit({
      t: 'openMenu',
      docId: 'd1',
      formNonce: 'n1',
      origin: PAGE_ORIGIN,
      requestId: 'r-missing',
      fieldKind: 'otp',
    });
    await waitForMsg(port, (m) => m.t === 'menu' && m.requestId === 'r-missing', 'menu r-missing');
    await mock.ext.storage.local.set({
      [LOCAL_SYNC_CACHE]: { syncedAt: FIXED_NOW, ciphers: [withoutTotp] },
    });
    port.emit({ t: 'fillTotp', docId: 'd1', requestId: 'r-missing', itemId: 'item-totp' });
    const missingResult = await waitForMsg(
      port,
      (m) => m.t === 'result' && m.requestId === 'r-missing',
      'result r-missing',
    );
    assert.deepEqual(
      missingResult,
      { t: 'result', requestId: 'r-missing', kind: 'stop', code: 'no_totp' },
    );
    assert.equal(mock.execCalls.some((c) => c.args[0]?.mode === 'fillOtp'), false);

    // Locked vault rejects openMenu and fillTotp.
    await mock.ext.storage.local.set({
      [LOCAL_SYNC_CACHE]: { syncedAt: FIXED_NOW, ciphers: [withTotp] },
    });
    port.emit({
      t: 'openMenu',
      docId: 'd1',
      formNonce: 'n1',
      origin: PAGE_ORIGIN,
      requestId: 'r-locked',
      fieldKind: 'otp',
    });
    await waitForMsg(port, (m) => m.t === 'menu' && m.requestId === 'r-locked', 'menu r-locked');
    await ctrl.handleMessage({ type: 'lock' });
    await waitForMsg(port, (m) => m.t === 'state' && m.locked === true, 'locked state');
    port.emit({ t: 'fillTotp', docId: 'd1', requestId: 'r-locked', itemId: 'item-totp' });
    const lockedResult = await waitForMsg(
      port,
      (m) => m.t === 'result' && m.requestId === 'r-locked',
      'result r-locked',
    );
    assert.deepEqual(
      lockedResult,
      { t: 'result', requestId: 'r-locked', kind: 'stop', code: 'expired' },
    );
    port.emit({
      t: 'openMenu',
      docId: 'd1',
      formNonce: 'n1',
      origin: PAGE_ORIGIN,
      requestId: 'r-locked-menu',
      fieldKind: 'otp',
    });
    const lockedMenu = await waitForMsg(
      port,
      (m) => m.t === 'menu' && m.requestId === 'r-locked-menu',
      'menu r-locked-menu',
    );
    assert.deepEqual(
      lockedMenu,
      { t: 'menu', requestId: 'r-locked-menu', items: [] },
    );
    assert.equal(mock.execCalls.some((c) => c.args[0]?.mode === 'fillOtp'), false);
  });

  it('aborts mid-flight fillTotp if the vault locks before fillOtp runs', async () => {
    let resolveLook!: (v: Array<{ result?: unknown }>) => void;
    const lookPending = new Promise<Array<{ result?: unknown }>>((resolve) => {
      resolveLook = resolve;
    });
    const mock = makeMockExt({
      onExecuteScript: async (call) => {
        if (call.args[0]?.mode === 'lookOtp') return lookPending;
        return [{ result: { ok: true, kind: 'single', count: 1 } }];
      },
    });
    const userKey = await seedUnlocked(mock, []);
    const withTotp = await makeEncryptedLoginCipher(userKey, {
      id: 'item-totp',
      name: 'Example 2FA',
      username: 'alice@example.test',
      uri: PAGE_URL,
      totp: TOTP_SECRET,
    });
    await mock.ext.storage.local.set({
      [LOCAL_SYNC_CACHE]: { syncedAt: FIXED_NOW, ciphers: [withTotp] },
    });

    const ctrl = createBackgroundController(mock.ext, undefined, {
      coreAssetLoader: async () => assets,
      now: () => FIXED_NOW,
    });
    const port = makeMockPort();
    ctrl.handleInlinePort(port.port);
    port.emit({ t: 'hello', docId: 'd1', origin: PAGE_ORIGIN });
    await waitForMsg(port, (m) => m.t === 'state', 'initial state');
    port.emit({
      t: 'openMenu',
      docId: 'd1',
      formNonce: 'n1',
      origin: PAGE_ORIGIN,
      requestId: 'r-midlock',
      fieldKind: 'otp',
    });
    await waitForMsg(port, (m) => m.t === 'menu' && m.requestId === 'r-midlock', 'menu r-midlock');

    port.emit({ t: 'fillTotp', docId: 'd1', requestId: 'r-midlock', itemId: 'item-totp' });
    await waitFor(() => mock.execCalls.length === 1, 'lookOtp executeScript call');
    assert.equal(mock.execCalls[0]?.args[0]?.mode, 'lookOtp');

    // Lock vault while lookOtp is in flight.
    await ctrl.handleMessage({ type: 'lock' });
    resolveLook([{ result: { ok: true, kind: 'single', count: 1 } }]);
    const midlockResult = await waitForMsg(
      port,
      (m) => m.t === 'result' && m.requestId === 'r-midlock',
      'result r-midlock',
    );

    assert.deepEqual(
      midlockResult,
      { t: 'result', requestId: 'r-midlock', kind: 'stop', code: 'locked' },
    );
    assert.equal(mock.execCalls.some((c) => c.args[0]?.mode === 'fillOtp'), false);
  });

  it('aborts fillTotp when tab URL changes mid-flight or reprompt is required', async () => {
    let changed = false;
    const mock = makeMockExt({
      onExecuteScript: async (call) => {
        if (call.args[0]?.mode === 'lookOtp' && changed) {
          mock.setTabUrl('https://other.example.test/2fa');
        }
        return [{ result: { ok: true, kind: 'single', count: 1 } }];
      },
    });
    const userKey = await seedUnlocked(mock, []);
    const repromptItem = await makeEncryptedLoginCipher(userKey, {
      id: 'item-reprompt',
      name: 'Reprompt 2FA',
      username: 'sec@example.test',
      uri: PAGE_URL,
      totp: TOTP_SECRET,
      reprompt: 1,
    });
    const normalItem = await makeEncryptedLoginCipher(userKey, {
      id: 'item-normal',
      name: 'Normal 2FA',
      username: 'norm@example.test',
      uri: PAGE_URL,
      totp: TOTP_SECRET,
    });
    await mock.ext.storage.local.set({
      [LOCAL_SYNC_CACHE]: { syncedAt: FIXED_NOW, ciphers: [repromptItem, normalItem] },
    });

    const ctrl = createBackgroundController(mock.ext, undefined, {
      coreAssetLoader: async () => assets,
      now: () => FIXED_NOW,
    });
    const port = makeMockPort();
    ctrl.handleInlinePort(port.port);
    port.emit({ t: 'hello', docId: 'd1', origin: PAGE_ORIGIN });
    await waitForMsg(port, (m) => m.t === 'state', 'initial state');

    // Reprompt item must stop without invoking executeScript.
    port.emit({
      t: 'openMenu',
      docId: 'd1',
      formNonce: 'n1',
      origin: PAGE_ORIGIN,
      requestId: 'r-reprompt',
      fieldKind: 'otp',
    });
    await waitForMsg(port, (m) => m.t === 'menu' && m.requestId === 'r-reprompt', 'menu r-reprompt');
    port.emit({ t: 'fillTotp', docId: 'd1', requestId: 'r-reprompt', itemId: 'item-reprompt' });
    const repromptResult = await waitForMsg(
      port,
      (m) => m.t === 'result' && m.requestId === 'r-reprompt',
      'result r-reprompt',
    );
    assert.deepEqual(
      repromptResult,
      { t: 'result', requestId: 'r-reprompt', kind: 'stop', code: 'reprompt' },
    );
    assert.equal(mock.execCalls.length, 0);

    // Tab navigation between lookOtp and fillOtp must abort with changed.
    changed = true;
    port.emit({
      t: 'openMenu',
      docId: 'd1',
      formNonce: 'n1',
      origin: PAGE_ORIGIN,
      requestId: 'r-nav',
      fieldKind: 'otp',
    });
    await waitForMsg(port, (m) => m.t === 'menu' && m.requestId === 'r-nav', 'menu r-nav');
    port.emit({ t: 'fillTotp', docId: 'd1', requestId: 'r-nav', itemId: 'item-normal' });
    const navResult = await waitForMsg(
      port,
      (m) => m.t === 'result' && m.requestId === 'r-nav',
      'result r-nav',
    );
    assert.deepEqual(
      navResult,
      { t: 'result', requestId: 'r-nav', kind: 'stop', code: 'changed' },
    );
    assert.equal(mock.execCalls.some((c) => c.args[0]?.mode === 'fillOtp'), false);
  });
});
