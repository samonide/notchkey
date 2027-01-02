import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { createBackgroundController } from '../src/background/controller.js';
import { bytesToBase64, randomBytes, utf8ToBytes } from '../src/crypto/bytes.js';
import { decryptV1, decryptV1String, encryptV1 } from '../src/crypto/enc-v1.js';
import { bytesToBase64Url } from '../src/passkeys/cbor-webauthn.js';
import {
  createPasskeyCredentialRecord,
  type Fido2CredentialRecord,
} from '../src/passkeys/fido2-record.js';
import {
  PASSKEY_PORT,
  PASSKEY_SCRIPT_ISOLATED_ID,
  PASSKEY_SCRIPT_MAIN_ID,
} from '../src/passkeys/protocol.js';
import type { ExtPort, ExtSender, WebExtApi } from '../src/platform/ext.js';
import {
  LOCAL_ACCOUNT,
  LOCAL_PASSKEY_SETTINGS,
  LOCAL_SYNC_CACHE,
  SESSION_PASSKEY_PROMPT,
} from '../src/platform/storage-keys.js';
import type { BgPendingPasskeyPrompt } from '../src/types/messages.js';
import type { StoredAccount } from '../src/types/vault.js';

const ROOT = process.cwd();
const BASE = 'https://vault.example.test';
const PAGE_URL = 'https://app.example.test/signin';
const PAGE_ORIGIN = 'https://app.example.test';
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

async function waitForPrompt(
  ctrl: ReturnType<typeof createBackgroundController>,
  timeoutMs = 5000,
): Promise<BgPendingPasskeyPrompt> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const res = await ctrl.handlePasskeyMessage({ type: 'getPendingPasskeyPrompt' });
    if (res.ok && 'prompt' in res && res.prompt) return res.prompt;
    await new Promise((r) => setTimeout(r, 2));
  }
  throw new Error(`Timed out waiting for passkey prompt after ${timeoutMs}ms`);
}

function makeMockExt(opts?: {
  tabUrl?: string;
  openPopup?: () => Promise<void>;
}) {
  const local = new Map<string, unknown>();
  const session = new Map<string, unknown>();
  const registered = new Map<string, Record<string, unknown>>();
  const tabRemovedListeners: Array<(tabId: number) => void> = [];
  const tabUpdatedListeners: Array<
    (tabId: number, info: { url?: string; status?: string }, tab: { id?: number; url?: string }) => void
  > = [];
  const stateChangedListeners: Array<() => void> = [];
  const badgeListeners: Array<() => void> = [];
  const badgeCalls: Array<{ text: string; tabId?: number }> = [];
  let openPopupCalls = 0;
  let stateChangedCount = 0;
  const tabUrl = opts?.tabUrl ?? PAGE_URL;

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
    action: {
      openPopup() {
        openPopupCalls++;
        return opts?.openPopup ? opts.openPopup() : Promise.resolve();
      },
      setBadgeText(details: { text: string; tabId?: number }) {
        badgeCalls.push(details);
        for (const cb of badgeListeners.splice(0)) cb();
      },
    } as NonNullable<WebExtApi['action']>,
    tabs: {
      async query() {
        return [{ id: 1, url: tabUrl, active: true, windowId: 1 }];
      },
      async get(tabId: number) {
        return { id: tabId, url: tabUrl, active: true, windowId: 1 };
      },
      onRemoved: {
        addListener(cb: (tabId: number) => void) {
          tabRemovedListeners.push(cb);
        },
      },
      onUpdated: {
        addListener(
          cb: (tabId: number, info: { url?: string; status?: string }, tab: { id?: number; url?: string }) => void,
        ) {
          tabUpdatedListeners.push(cb);
        },
      },
    },
    scripting: {
      async executeScript() {
        return [];
      },
      async registerContentScripts(scripts) {
        for (const s of scripts) registered.set(s.id, s as unknown as Record<string, unknown>);
      },
      async unregisterContentScripts(filter) {
        for (const id of filter?.ids ?? [...registered.keys()]) registered.delete(id);
      },
      async getRegisteredContentScripts(filter) {
        const list = [...registered.values()];
        if (!filter?.ids) return list as never;
        return list.filter((s) => filter.ids!.includes(String(s.id))) as never;
      },
    },
    runtime: {
      id: 'ext-passkey-id',
      getURL: (p) => `chrome-extension://ext-passkey-id/${p}`,
      async sendMessage<T = unknown>(msg: unknown) {
        if (msg && typeof msg === 'object' && (msg as { type?: string }).type === 'stateChanged') {
          stateChangedCount++;
          for (const cb of stateChangedListeners.splice(0)) cb();
        }
        return undefined as T;
      },
      onMessage: { addListener() {} },
    },
  };

  return {
    ext,
    local,
    session,
    registered,
    badgeCalls,
    get openPopupCalls() {
      return openPopupCalls;
    },
    get stateChangedCount() {
      return stateChangedCount;
    },
    emitTabRemoved(tabId: number) {
      for (const cb of tabRemovedListeners) cb(tabId);
    },
    emitTabUpdated(tabId: number, info: { url?: string; status?: string }) {
      for (const cb of tabUpdatedListeners) cb(tabId, info, { id: tabId, url: info.url });
    },
    waitForStateChanged() {
      return new Promise<void>((resolve) => {
        stateChangedListeners.push(resolve);
      });
    },
    async waitForBadge(expected: { text: string; tabId?: number }) {
      while (
        !badgeCalls.some((c) => c.text === expected.text && c.tabId === expected.tabId)
      ) {
        await new Promise<void>((resolve) => {
          badgeListeners.push(resolve);
        });
      }
    },
  };
}

function makePasskeyPort(senderOverrides?: Partial<ExtSender>) {
  const sent: Array<Record<string, unknown>> = [];
  const replyWaiters = new Map<string, Array<(msg: Record<string, unknown>) => void>>();
  const msgListeners: Array<(msg: unknown) => void> = [];
  const disconnectListeners: Array<() => void> = [];
  const sender: ExtSender = {
    id: 'ext-passkey-id',
    frameId: 0,
    url: PAGE_URL,
    origin: PAGE_ORIGIN,
    tab: { id: 1, url: PAGE_URL, active: true },
    ...senderOverrides,
  };
  const port: ExtPort = {
    name: PASSKEY_PORT,
    sender,
    postMessage(msg: unknown) {
      const rec = msg as Record<string, unknown>;
      sent.push(rec);
      if (typeof rec.requestId === 'string') {
        const waiters = replyWaiters.get(rec.requestId);
        if (waiters) {
          replyWaiters.delete(rec.requestId);
          for (const cb of waiters) cb(rec);
        }
      }
    },
    disconnect() {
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
    emit(msg: unknown) {
      for (const cb of msgListeners) cb(msg);
    },
    waitForReply(requestId: string) {
      const existing = sent.find((m) => m.requestId === requestId);
      if (existing) return Promise.resolve(existing);
      return new Promise<Record<string, unknown>>((resolve) => {
        const list = replyWaiters.get(requestId) ?? [];
        list.push(resolve);
        replyWaiters.set(requestId, list);
      });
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
    email: 'owner@example.test',
    kdf: { kdf: 0, iterations: 600_000 },
    wrappedUserKey: 'mock-wrapped',
    deviceId: 'dev-1',
    encryptedRefreshToken: null,
  };
  await mock.ext.storage.local.set({
    [LOCAL_ACCOUNT]: account,
    [LOCAL_SYNC_CACHE]: { syncedAt: FIXED_NOW, ciphers },
  });
  await mock.ext.storage.session.set({
    userKeyB64: bytesToBase64(userKey),
    userKeyVersion: 1,
    accessToken: 'live-tok',
    lockAt: FIXED_NOW + 60_000,
    stayDuration: '12h',
  });
  return userKey;
}

describe('Wave 2B passkeys controller wiring and bridge guards', () => {
  it('registers nk-passkeys port and gates all 4 popup routes behind isAllowedSender in background/index.ts', () => {
    const src = fs.readFileSync('src/background/index.ts', 'utf8');
    assert.ok(src.includes('port.name === PASSKEY_PORT'));
    assert.ok(src.includes('controller.handlePasskeyPort(port)'));
    assert.ok(src.includes('controller.reconcilePasskeyRegistration()'));
    for (const t of [
      'getPasskeySettings',
      'setPasskeySettings',
      'getPendingPasskeyPrompt',
      'resolvePasskeyPrompt',
    ]) {
      assert.ok(src.includes(`'${t}'`), `Missing ${t} in background/index.ts`);
    }
    const guardIdx = src.indexOf('isAllowedSender(sender,');
    const dispatchIdx = src.indexOf('PASSKEY_REQUEST_TYPES.has(req.type)');
    assert.ok(guardIdx > 0 && dispatchIdx > guardIdx);
  });

  it('keeps passkeys opt-in by default and syncs dynamic content scripts on toggle and startup', async () => {
    const mock = makeMockExt();
    const ctrl = createBackgroundController(mock.ext, undefined, {
      coreAssetLoader: async () => assets,
      now: () => FIXED_NOW,
    });

    const initial = await ctrl.handlePasskeyMessage({ type: 'getPasskeySettings' });
    assert.deepEqual(initial, { ok: true, enabled: false, excludedSites: [] });
    assert.equal(mock.registered.size, 0);

    const enabled = await ctrl.handlePasskeyMessage({
      type: 'setPasskeySettings',
      enabled: true,
      excludedSites: ['skip.example.test'],
    });
    assert.deepEqual(enabled, { ok: true, enabled: true, excludedSites: ['skip.example.test'] });
    assert.equal(mock.registered.has(PASSKEY_SCRIPT_MAIN_ID), true);
    assert.equal(mock.registered.has(PASSKEY_SCRIPT_ISOLATED_ID), true);

    // Clear registry to simulate restart, then reconcile from persisted opt-in settings.
    mock.registered.clear();
    assert.equal(await ctrl.reconcilePasskeyRegistration(), true);
    assert.equal(mock.registered.size, 2);

    const disabled = await ctrl.handlePasskeyMessage({
      type: 'setPasskeySettings',
      enabled: false,
    });
    assert.deepEqual(disabled, { ok: true, enabled: false, excludedSites: ['skip.example.test'] });
    assert.equal(mock.registered.size, 0);
  });

  it('falls back instantly when locked without hanging any prompt', async () => {
    const mock = makeMockExt();
    await mock.ext.storage.local.set({
      [LOCAL_PASSKEY_SETTINGS]: { enabled: true, excludedSites: [] },
    });
    const ctrl = createBackgroundController(mock.ext, undefined, {
      coreAssetLoader: async () => assets,
      now: () => FIXED_NOW,
    });
    const p = makePasskeyPort();
    ctrl.handlePasskeyPort(p.port);
    p.emit({
      t: 'get',
      requestId: 'req-locked',
      origin: PAGE_ORIGIN,
      options: { challenge: bytesToBase64Url(new Uint8Array(32)), rpId: 'example.test' },
    });
    const reply = await waitFor(
      () => p.sent.find((m) => m.requestId === 'req-locked'),
      'locked fallback reply',
    );
    assert.deepEqual(reply, {
      t: 'reply',
      requestId: 'req-locked',
      reply: { kind: 'fallback', reason: 'locked' },
    });
    assert.deepEqual(await ctrl.handlePasskeyMessage({ type: 'getPendingPasskeyPrompt' }), {
      ok: true,
      prompt: null,
    });
  });

  it('completes unlocked passkey create + get round-trip with encrypted storage and zero keyValue leak', async () => {
    const serverCiphers = new Map<string, Record<string, unknown>>();
    let nextId = 1;
    const mock = makeMockExt();
    const fakeFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes('/api/sync')) {
        return new Response(
          JSON.stringify({ ciphers: [...serverCiphers.values()], folders: [], collections: [] }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url.includes('/api/ciphers/') && method === 'GET') {
        const id = url.split('/api/ciphers/')[1]!;
        const found = serverCiphers.get(id);
        return found
          ? new Response(JSON.stringify(found), { status: 200, headers: { 'content-type': 'application/json' } })
          : new Response('{}', { status: 404, headers: { 'content-type': 'application/json' } });
      }
      if (url.includes('/api/ciphers') && (method === 'POST' || method === 'PUT')) {
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        const id = method === 'PUT' ? url.split('/api/ciphers/')[1]! : `cipher-${nextId++}`;
        const stored = { ...body, id };
        serverCiphers.set(id, stored);
        return new Response(JSON.stringify({ id }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      return new Response('{}', { status: 404, headers: { 'content-type': 'application/json' } });
    };

    const userKey = await seedUnlocked(mock, []);
    await mock.ext.storage.local.set({
      [LOCAL_PASSKEY_SETTINGS]: { enabled: true, excludedSites: [] },
    });
    const ctrl = createBackgroundController(mock.ext, fakeFetch, {
      coreAssetLoader: async () => assets,
      now: () => FIXED_NOW,
    });
    const p = makePasskeyPort();
    ctrl.handlePasskeyPort(p.port);

    // 1) Create passkey through port + popup prompt resolution.
    p.emit({
      t: 'create',
      requestId: 'req-create',
      origin: PAGE_ORIGIN,
      options: {
        challenge: bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32))),
        rp: { id: 'example.test', name: 'Example App' },
        user: {
          id: bytesToBase64Url(new Uint8Array([1, 2, 3, 4])),
          name: 'ada@example.test',
          displayName: 'Ada',
        },
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      },
    });
    const createPrompt = await waitForPrompt(ctrl);
    assert.equal(createPrompt.op, 'create');
    assert.equal(createPrompt.rpId, 'example.test');

    const resolvedCreate = await ctrl.handlePasskeyMessage({
      type: 'resolvePasskeyPrompt',
      promptId: createPrompt.promptId,
      action: 'approve',
    });
    assert.deepEqual(resolvedCreate, { ok: true, resolved: true });

    const createReplyMsg = await waitFor(
      () => p.sent.find((m) => m.requestId === 'req-create'),
      'create reply',
    );
    const createReply = createReplyMsg.reply as {
      kind: string;
      op: string;
      value: { id: string; type: string };
    };
    assert.equal(createReply.kind, 'credential');
    assert.equal(createReply.op, 'create');
    assert.equal(createReply.value.type, 'public-key');
    assert.equal(JSON.stringify(createReply).includes('keyValue'), false);

    // Server stored encrypted fido2Credentials (not plaintext rpId / credentialId).
    assert.equal(serverCiphers.size, 1);
    const savedCipher = [...serverCiphers.values()][0]!;
    const savedLogin = savedCipher.login as { fido2Credentials: Array<Record<string, unknown>> };
    assert.equal(savedLogin.fido2Credentials.length, 1);
    const encEntry = savedLogin.fido2Credentials[0]!;
    assert.ok(String(encEntry.keyValue).startsWith('2.'));
    assert.ok(String(encEntry.credentialId).startsWith('2.'));
    assert.equal(JSON.stringify(encEntry).includes(createReply.value.id), false);

    // Also add a trashed cipher with the same RP ID to verify filtering excludes it.
    const trashedCipher = {
      id: 'cipher-trashed',
      type: 1,
      deletedDate: new Date(FIXED_NOW).toISOString(),
      name: await encryptV1(new TextEncoder().encode('Trashed'), userKey),
      login: { fido2Credentials: [encEntry] },
    };
    const cacheObj = (await mock.ext.storage.local.get(LOCAL_SYNC_CACHE))[LOCAL_SYNC_CACHE] as {
      syncedAt: number;
      ciphers: Array<Record<string, unknown>>;
    };
    await mock.ext.storage.local.set({
      [LOCAL_SYNC_CACHE]: { ...cacheObj, ciphers: [...cacheObj.ciphers, trashedCipher] },
    });

    // 2) Get passkey through port + popup prompt resolution (secret-free candidate).
    p.emit({
      t: 'get',
      requestId: 'req-get',
      origin: PAGE_ORIGIN,
      options: {
        challenge: bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32))),
        rpId: 'example.test',
      },
    });
    const getPrompt = await waitForPrompt(ctrl);
    assert.equal(getPrompt.op, 'get');
    assert.equal(getPrompt.candidates?.length, 1);
    assert.equal(JSON.stringify(getPrompt).includes('keyValue'), false);
    assert.equal(getPrompt.candidates?.[0]?.summary.credentialId, createReply.value.id);

    const resolvedGet = await ctrl.handlePasskeyMessage({
      type: 'resolvePasskeyPrompt',
      promptId: getPrompt.promptId,
      action: 'approve',
      credentialId: createReply.value.id,
    });
    assert.deepEqual(resolvedGet, { ok: true, resolved: true });

    const getReplyMsg = await waitFor(
      () => p.sent.find((m) => m.requestId === 'req-get'),
      'get reply',
    );
    const getReply = getReplyMsg.reply as {
      kind: string;
      op: string;
      value: { id: string; response: { signature: string } };
    };
    assert.equal(getReply.kind, 'credential');
    assert.equal(getReply.op, 'get');
    assert.equal(getReply.value.id, createReply.value.id);
    assert.ok(getReply.value.response.signature.length > 0);
    assert.equal(JSON.stringify(getReply).includes('keyValue'), false);
  });

  it('cancels pending passkey prompt on mid-flight lock and wipes settings on signOut', async () => {
    const mock = makeMockExt();
    await seedUnlocked(mock, []);
    await mock.ext.storage.local.set({
      [LOCAL_PASSKEY_SETTINGS]: { enabled: true, excludedSites: [] },
    });
    const ctrl = createBackgroundController(mock.ext, undefined, {
      coreAssetLoader: async () => assets,
      now: () => FIXED_NOW,
    });
    await ctrl.reconcilePasskeyRegistration();
    assert.equal(mock.registered.size, 2);

    const p = makePasskeyPort();
    ctrl.handlePasskeyPort(p.port);
    p.emit({
      t: 'create',
      requestId: 'req-midlock',
      origin: PAGE_ORIGIN,
      options: {
        challenge: bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32))),
        rp: { id: 'example.test', name: 'Example' },
        user: { id: bytesToBase64Url(new Uint8Array([9, 8])), name: 'u@example.test' },
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      },
    });
    await waitForPrompt(ctrl);

    // Locking must immediately resolve pending prompt with fallback (never hang).
    await ctrl.handleMessage({ type: 'lock' });
    const lockReply = await waitFor(
      () => p.sent.find((m) => m.requestId === 'req-midlock'),
      'midlock fallback reply',
    );
    assert.equal((lockReply.reply as { kind: string }).kind, 'fallback');
    assert.deepEqual(await ctrl.handlePasskeyMessage({ type: 'getPendingPasskeyPrompt' }), {
      ok: true,
      prompt: null,
    });

    // Sign-out must wipe LOCAL_PASSKEY_SETTINGS and unregister dynamic scripts.
    await ctrl.handleMessage({ type: 'signOut' });
    await waitFor(() => mock.registered.size === 0, 'passkey scripts unregistered on signOut');
    const stored = await mock.ext.storage.local.get(LOCAL_PASSKEY_SETTINGS);
    assert.equal(LOCAL_PASSKEY_SETTINGS in stored, false);
  });

  it('passkeys-bridge consumes runtime.lastError on disconnect and verifies cancel nonce at runtime', async () => {
    const g = globalThis as Record<PropertyKey, unknown>;
    const prevWin = g.window;
    const prevChrome = g.chrome;
    const prevBrowser = g.browser;
    const guardSym = Symbol.for('notchkey.passkeys.bridge');
    const prevGuard = g[guardSym];

    let lastErrorReads = 0;
    let throwOnPost = false;
    const msgToBg: Array<Record<string, unknown>> = [];
    const msgToMain: Array<Record<string, unknown>> = [];
    const winListeners = new Map<string, Array<(ev: unknown) => void>>();
    const portMsgListeners: Array<(msg: unknown) => void> = [];
    const portDiscListeners: Array<() => void> = [];

    const fakeWindow = {
      location: { origin: PAGE_ORIGIN },
      top: null as unknown,
      addEventListener(type: string, cb: (ev: unknown) => void) {
        const list = winListeners.get(type) ?? [];
        list.push(cb);
        winListeners.set(type, list);
      },
      postMessage(msg: unknown) {
        msgToMain.push(msg as Record<string, unknown>);
      },
    };
    fakeWindow.top = fakeWindow;

    const fakePort = {
      postMessage(msg: unknown) {
        if (throwOnPost) throw new Error('port disconnected');
        msgToBg.push(msg as Record<string, unknown>);
      },
      disconnect() {
        for (const cb of portDiscListeners) cb();
      },
      onMessage: {
        addListener(cb: (msg: unknown) => void) {
          portMsgListeners.push(cb);
        },
      },
      onDisconnect: {
        addListener(cb: () => void) {
          portDiscListeners.push(cb);
        },
      },
    };

    const fakeChrome = {
      runtime: {
        get lastError() {
          lastErrorReads++;
          return { message: 'bfcache disconnect' };
        },
        connect() {
          return fakePort;
        },
      },
    };

    delete g[guardSym];
    delete g.browser;
    g.window = fakeWindow;
    g.chrome = fakeChrome;

    try {
      await import('../src/content/passkeys-bridge.js');
      const dispatch = (data: Record<string, unknown>) => {
        for (const cb of winListeners.get('message') ?? []) {
          cb({ source: fakeWindow, origin: PAGE_ORIGIN, data });
        }
      };

      // Start request r1 with nonce n1.
      dispatch({
        source: 'nk-passkeys-main',
        nonce: 'n1',
        requestId: 'r1',
        op: 'get',
        options: { challenge: bytesToBase64Url(new Uint8Array(16)) },
      });
      assert.equal(msgToBg.length, 1);
      assert.equal(msgToBg[0]?.t, 'get');

      // Wrong nonce cancel must be ignored.
      dispatch({
        source: 'nk-passkeys-main',
        nonce: 'wrong-nonce',
        requestId: 'r1',
        op: 'cancel',
      });
      assert.equal(msgToBg.length, 1);

      // Matching nonce cancel must forward cancel to background.
      dispatch({
        source: 'nk-passkeys-main',
        nonce: 'n1',
        requestId: 'r1',
        op: 'cancel',
      });
      assert.equal(msgToBg.length, 2);
      assert.deepEqual(msgToBg[1], { t: 'cancel', requestId: 'r1' });

      // Start request r2, then disconnect port: lastError must be consumed and r2 gets fallback.
      dispatch({
        source: 'nk-passkeys-main',
        nonce: 'n2',
        requestId: 'r2',
        op: 'get',
        options: { challenge: bytesToBase64Url(new Uint8Array(16)) },
      });
      fakePort.disconnect();
      assert.ok(lastErrorReads >= 1, 'Expected runtime.lastError to be read in onDisconnect');
      const r2Reply = msgToMain.find((m) => m.requestId === 'r2' && m.op === 'reply');
      assert.ok(r2Reply);
      assert.equal((r2Reply.reply as { kind: string }).kind, 'fallback');

      // Start r3, then make postMessage throw on r4: BOTH r3 and r4 must fall back cleanly.
      dispatch({
        source: 'nk-passkeys-main',
        nonce: 'n3',
        requestId: 'r3',
        op: 'get',
        options: { challenge: bytesToBase64Url(new Uint8Array(16)) },
      });
      throwOnPost = true;
      dispatch({
        source: 'nk-passkeys-main',
        nonce: 'n4',
        requestId: 'r4',
        op: 'get',
        options: { challenge: bytesToBase64Url(new Uint8Array(16)) },
      });
      const r3Reply = msgToMain.find((m) => m.requestId === 'r3' && m.op === 'reply');
      const r4Reply = msgToMain.find((m) => m.requestId === 'r4' && m.op === 'reply');
      assert.ok(r3Reply, 'Expected in-flight r3 to fall back when port.postMessage throws');
      assert.equal((r3Reply.reply as { kind: string }).kind, 'fallback');
      assert.ok(r4Reply, 'Expected r4 to fall back when port.postMessage throws');
      assert.equal((r4Reply.reply as { kind: string }).kind, 'fallback');
    } finally {
      g.window = prevWin;
      g.chrome = prevChrome;
      g.browser = prevBrowser;
      if (prevGuard === undefined) delete g[guardSym];
      else g[guardSym] = prevGuard;
    }
  });

  it('auto-opens popup, falls back to PK badge on openPopup failure, and clears badge on resolve', async () => {
    // Case A: openPopup succeeds -> called once, no PK badge set.
    const mockOk = makeMockExt();
    await seedUnlocked(mockOk, []);
    await mockOk.ext.storage.local.set({
      [LOCAL_PASSKEY_SETTINGS]: { enabled: true, excludedSites: [] },
    });
    const ctrlOk = createBackgroundController(mockOk.ext, undefined, {
      coreAssetLoader: async () => assets,
      now: () => FIXED_NOW,
    });
    const pOk = makePasskeyPort();
    ctrlOk.handlePasskeyPort(pOk.port);
    const promptShownOk = mockOk.waitForStateChanged();
    pOk.emit({
      t: 'create',
      requestId: 'req-open-ok',
      origin: PAGE_ORIGIN,
      options: {
        challenge: bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32))),
        rp: { id: 'example.test', name: 'Example' },
        user: { id: bytesToBase64Url(new Uint8Array([1, 2])), name: 'a@example.test' },
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      },
    });
    await promptShownOk;
    await Promise.resolve();
    assert.equal(mockOk.openPopupCalls, 1, 'Expected openPopup to be invoked on passkey prompt');
    assert.equal(
      mockOk.badgeCalls.some((c) => c.text === 'PK'),
      false,
      'Did not expect fallback badge when openPopup succeeds',
    );
    const pendingOk = await ctrlOk.handlePasskeyMessage({ type: 'getPendingPasskeyPrompt' });
    assert.ok(pendingOk.ok && 'prompt' in pendingOk && pendingOk.prompt);
    const settledOk = mockOk.waitForStateChanged();
    await ctrlOk.handlePasskeyMessage({
      type: 'resolvePasskeyPrompt',
      promptId: pendingOk.prompt.promptId,
      action: 'native',
    });
    await pOk.waitForReply('req-open-ok');
    await settledOk;

    // Case B: openPopup rejects -> falls back to PK badge and clears it on settlement.
    const mockFail = makeMockExt({
      openPopup: async () => {
        throw new Error('Could not find an active browser window.');
      },
    });
    await seedUnlocked(mockFail, []);
    await mockFail.ext.storage.local.set({
      [LOCAL_PASSKEY_SETTINGS]: { enabled: true, excludedSites: [] },
    });
    const ctrlFail = createBackgroundController(mockFail.ext, undefined, {
      coreAssetLoader: async () => assets,
      now: () => FIXED_NOW,
    });
    const pFail = makePasskeyPort({ tab: { id: 7, url: PAGE_URL, active: true } });
    mockFail.ext.tabs!.get = async (tabId: number) => ({ id: tabId, url: PAGE_URL, active: true, windowId: 1 });
    ctrlFail.handlePasskeyPort(pFail.port);
    const promptShownFail = mockFail.waitForStateChanged();
    pFail.emit({
      t: 'create',
      requestId: 'req-open-fail',
      origin: PAGE_ORIGIN,
      options: {
        challenge: bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32))),
        rp: { id: 'example.test', name: 'Example' },
        user: { id: bytesToBase64Url(new Uint8Array([3, 4])), name: 'b@example.test' },
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      },
    });
    await promptShownFail;
    await mockFail.waitForBadge({ text: 'PK', tabId: 7 });
    assert.equal(mockFail.openPopupCalls, 1);
    assert.deepEqual(mockFail.badgeCalls, [{ text: 'PK', tabId: 7 }]);

    const pendingFail = await ctrlFail.handlePasskeyMessage({ type: 'getPendingPasskeyPrompt' });
    assert.ok(pendingFail.ok && 'prompt' in pendingFail && pendingFail.prompt);
    await ctrlFail.handlePasskeyMessage({
      type: 'resolvePasskeyPrompt',
      promptId: pendingFail.prompt.promptId,
      action: 'cancel',
    });
    await pFail.waitForReply('req-open-fail');
    assert.deepEqual(mockFail.badgeCalls.at(-1), { text: '', tabId: 7 });
  });

  it('times out unanswered passkey prompt after 60s to native fallback without approving (fake timers)', async (t) => {
    t.mock.timers.enable({ apis: ['setTimeout'] });
    const mock = makeMockExt({
      openPopup: async () => {
        throw new Error('unsupported');
      },
    });
    await seedUnlocked(mock, []);
    await mock.ext.storage.local.set({
      [LOCAL_PASSKEY_SETTINGS]: { enabled: true, excludedSites: [] },
    });
    const ctrl = createBackgroundController(mock.ext, undefined, {
      coreAssetLoader: async () => assets,
      now: () => FIXED_NOW,
    });
    const p = makePasskeyPort();
    ctrl.handlePasskeyPort(p.port);
    const promptShown = mock.waitForStateChanged();
    p.emit({
      t: 'create',
      requestId: 'req-timeout',
      origin: PAGE_ORIGIN,
      options: {
        challenge: bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32))),
        rp: { id: 'example.test', name: 'Example' },
        user: { id: bytesToBase64Url(new Uint8Array([5, 6])), name: 't@example.test' },
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      },
    });
    await promptShown;
    await mock.waitForBadge({ text: 'PK', tabId: 1 });

    // Still pending at 59.999s.
    t.mock.timers.tick(59_999);
    const before = await ctrl.handlePasskeyMessage({ type: 'getPendingPasskeyPrompt' });
    assert.ok(before.ok && 'prompt' in before && before.prompt !== null);
    assert.equal(p.sent.length, 0);

    // At 60.000s it MUST fall back to native (never approve), clear badge, and notifyStateChanged.
    const countBeforeTimeout = mock.stateChangedCount;
    t.mock.timers.tick(1);
    const reply = await p.waitForReply('req-timeout');
    assert.deepEqual(reply, {
      t: 'reply',
      requestId: 'req-timeout',
      reply: { kind: 'fallback', reason: 'user_chose_native' },
    });
    const after = await ctrl.handlePasskeyMessage({ type: 'getPendingPasskeyPrompt' });
    assert.deepEqual(after, { ok: true, prompt: null });
    assert.deepEqual(mock.badgeCalls.at(-1), { text: '', tabId: 1 });
    assert.ok(mock.stateChangedCount > countBeforeTimeout, 'Expected stateChanged on timeout');
  });

  it('settles pending passkey prompt on requesting tab removal and cancels timer cleanly (fake timers)', async (t) => {
    t.mock.timers.enable({ apis: ['setTimeout'] });
    const mock = makeMockExt({
      openPopup: async () => {
        throw new Error('unsupported');
      },
    });
    await seedUnlocked(mock, []);
    await mock.ext.storage.local.set({
      [LOCAL_PASSKEY_SETTINGS]: { enabled: true, excludedSites: [] },
    });
    const ctrl = createBackgroundController(mock.ext, undefined, {
      coreAssetLoader: async () => assets,
      now: () => FIXED_NOW,
    });
    const p = makePasskeyPort({ tab: { id: 42, url: PAGE_URL, active: true } });
    mock.ext.tabs!.get = async (tabId: number) => ({ id: tabId, url: PAGE_URL, active: true, windowId: 1 });
    ctrl.handlePasskeyPort(p.port);
    const promptShown = mock.waitForStateChanged();
    p.emit({
      t: 'create',
      requestId: 'req-tab-close',
      origin: PAGE_ORIGIN,
      options: {
        challenge: bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32))),
        rp: { id: 'example.test', name: 'Example' },
        user: { id: bytesToBase64Url(new Uint8Array([7, 8])), name: 'tab@example.test' },
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      },
    });
    await promptShown;
    await mock.waitForBadge({ text: 'PK', tabId: 42 });

    // Closing an unrelated tab must leave the prompt intact.
    mock.emitTabRemoved(99);
    const stillPending = await ctrl.handlePasskeyMessage({ type: 'getPendingPasskeyPrompt' });
    assert.ok(stillPending.ok && 'prompt' in stillPending && stillPending.prompt !== null);

    // Closing tab 42 must immediately settle to native fallback, clear badge, and cancel timer.
    const countBeforeClose = mock.stateChangedCount;
    mock.emitTabRemoved(42);
    const reply = await p.waitForReply('req-tab-close');
    assert.deepEqual(reply, {
      t: 'reply',
      requestId: 'req-tab-close',
      reply: { kind: 'fallback', reason: 'user_chose_native' },
    });
    assert.deepEqual(await ctrl.handlePasskeyMessage({ type: 'getPendingPasskeyPrompt' }), {
      ok: true,
      prompt: null,
    });
    assert.deepEqual(mock.badgeCalls.at(-1), { text: '', tabId: 42 });
    const countAfterClose = mock.stateChangedCount;
    assert.ok(countAfterClose > countBeforeClose, 'Expected stateChanged on tab removal');

    // Advancing past 60s must not fire a second stateChanged or badge clear.
    const badgeCountAfterClose = mock.badgeCalls.length;
    t.mock.timers.tick(60_000);
    assert.equal(mock.stateChangedCount, countAfterClose);
    assert.equal(mock.badgeCalls.length, badgeCountAfterClose);
  });

  it('clears fallback badge and cancels timeout timer when vault locks', async (t) => {
    t.mock.timers.enable({ apis: ['setTimeout'] });
    const mock = makeMockExt({
      openPopup: async () => {
        throw new Error('unsupported');
      },
    });
    await seedUnlocked(mock, []);
    await mock.ext.storage.local.set({
      [LOCAL_PASSKEY_SETTINGS]: { enabled: true, excludedSites: [] },
    });
    const ctrl = createBackgroundController(mock.ext, undefined, {
      coreAssetLoader: async () => assets,
      now: () => FIXED_NOW,
    });
    const p = makePasskeyPort({ tab: { id: 5, url: PAGE_URL, active: true } });
    mock.ext.tabs!.get = async (tabId: number) => ({ id: tabId, url: PAGE_URL, active: true, windowId: 1 });
    ctrl.handlePasskeyPort(p.port);
    const promptShown = mock.waitForStateChanged();
    p.emit({
      t: 'create',
      requestId: 'req-lock-badge',
      origin: PAGE_ORIGIN,
      options: {
        challenge: bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32))),
        rp: { id: 'example.test', name: 'Example' },
        user: { id: bytesToBase64Url(new Uint8Array([1, 3])), name: 'lock@example.test' },
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      },
    });
    await promptShown;
    await mock.waitForBadge({ text: 'PK', tabId: 5 });
    assert.deepEqual(mock.badgeCalls, [{ text: 'PK', tabId: 5 }]);

    await ctrl.handleMessage({ type: 'lock' });
    await p.waitForReply('req-lock-badge');
    assert.deepEqual(mock.badgeCalls.at(-1), { text: '', tabId: 5 });

    const countAfterLock = mock.stateChangedCount;
    const badgeCountAfterLock = mock.badgeCalls.length;
    t.mock.timers.tick(60_000);
    assert.equal(mock.stateChangedCount, countAfterLock);
    assert.equal(mock.badgeCalls.length, badgeCountAfterLock);
  });

  it('passkeys-main falls back to native if isolated bridge acks then never replies (fake timers)', async () => {
    const g = globalThis as Record<PropertyKey, unknown>;
    const prevWin = g.window;
    const prevNav = g.navigator;
    const guardSym = Symbol.for('notchkey.passkeys.main');
    const prevGuard = g[guardSym];

    let nextTimerId = 1;
    const timers = new Map<number, { fn: () => void; ms: number }>();
    const winListeners = new Map<string, Array<(ev: unknown) => void>>();
    const posted: Array<Record<string, unknown>> = [];
    let nativeGetCalls = 0;

    const fakeWindow = {
      location: { origin: PAGE_ORIGIN },
      top: null as unknown,
      addEventListener(type: string, cb: (ev: unknown) => void) {
        const list = winListeners.get(type) ?? [];
        list.push(cb);
        winListeners.set(type, list);
      },
      setTimeout(fn: () => void, ms: number) {
        const id = nextTimerId++;
        timers.set(id, { fn, ms });
        return id;
      },
      clearTimeout(id: number) {
        timers.delete(id);
      },
      postMessage(msg: unknown) {
        const rec = msg as Record<string, unknown>;
        posted.push(rec);
        // Simulate bridge sending ack immediately and then vanishing (no reply ever sent).
        if (rec.op === 'get') {
          for (const cb of winListeners.get('message') ?? []) {
            cb({
              source: fakeWindow,
              origin: PAGE_ORIGIN,
              data: {
                source: 'nk-passkeys-bridge',
                nonce: rec.nonce,
                requestId: rec.requestId,
                op: 'ack',
              },
            });
          }
        }
      },
    };
    fakeWindow.top = fakeWindow;

    const fakeCredentials = {
      create: async (_opts?: CredentialCreationOptions): Promise<Credential | null> => null,
      get: async (_opts?: CredentialRequestOptions): Promise<Credential | null> => {
        nativeGetCalls++;
        return { id: 'native-cred' } as unknown as Credential;
      },
    };

    delete g[guardSym];
    g.window = fakeWindow;
    Object.defineProperty(g, 'navigator', {
      value: { credentials: fakeCredentials },
      configurable: true,
      writable: true,
    });

    try {
      await import('../src/content/passkeys-main.js');
      const getPromise = fakeCredentials.get({
        publicKey: { challenge: new Uint8Array([1, 2, 3, 4]) },
      } as CredentialRequestOptions);

      // Ack cleared the 1s ack timer; an overall reply timer must still be armed (> 60s).
      assert.equal(timers.size, 1, 'Expected an overall reply timeout timer after ack');
      const [timerId, entry] = [...timers.entries()][0]!;
      assert.ok(entry.ms > 60_000, `Expected reply timeout > 60s, got ${entry.ms}`);
      timers.delete(timerId);
      entry.fn();

      const res = await getPromise;
      assert.deepEqual(res, { id: 'native-cred' });
      assert.equal(nativeGetCalls, 1);
      assert.ok(
        posted.some((m) => m.op === 'cancel'),
        'Expected best-effort cancel message on reply timeout',
      );
    } finally {
      g.window = prevWin;
      if (prevNav === undefined) delete g.navigator;
      else {
        Object.defineProperty(g, 'navigator', {
          value: prevNav,
          configurable: true,
          writable: true,
        });
      }
      if (prevGuard === undefined) delete g[guardSym];
      else g[guardSym] = prevGuard;
    }
  });

  it('settles pending passkey prompt on navigation away, bridge disconnect, and tracks non-secret session metadata', async (t) => {
    t.mock.timers.enable({ apis: ['setTimeout'] });
    const mock = makeMockExt({
      openPopup: async () => {
        throw new Error('unsupported');
      },
    });
    await seedUnlocked(mock, []);
    await mock.ext.storage.local.set({
      [LOCAL_PASSKEY_SETTINGS]: { enabled: true, excludedSites: [] },
    });
    const ctrl = createBackgroundController(mock.ext, undefined, {
      coreAssetLoader: async () => assets,
      now: () => FIXED_NOW,
    });

    // Case 1: cross-origin navigation settles to native and clears session metadata + badge.
    const pNav = makePasskeyPort({ tab: { id: 11, url: PAGE_URL, active: true } });
    mock.ext.tabs!.get = async (tabId: number) => ({ id: tabId, url: PAGE_URL, active: true, windowId: 1 });
    ctrl.handlePasskeyPort(pNav.port);
    const navShown = mock.waitForStateChanged();
    pNav.emit({
      t: 'create',
      requestId: 'req-nav',
      origin: PAGE_ORIGIN,
      options: {
        challenge: bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32))),
        rp: { id: 'example.test', name: 'Example' },
        user: { id: bytesToBase64Url(new Uint8Array([9, 10])), name: 'nav@example.test' },
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      },
    });
    await navShown;
    await mock.waitForBadge({ text: 'PK', tabId: 11 });

    const sessMeta = mock.session.get(SESSION_PASSKEY_PROMPT) as Record<string, unknown> | undefined;
    assert.ok(sessMeta, 'Expected non-secret pending prompt metadata in storage.session');
    assert.equal(sessMeta.rpId, 'example.test');
    assert.equal(sessMeta.origin, PAGE_ORIGIN);
    assert.equal(sessMeta.requestId, 'req-nav');
    assert.equal(sessMeta.tabId, 11);
    assert.equal('keyValue' in sessMeta, false);
    assert.equal('userName' in sessMeta, false);

    // Same-origin SPA navigation must leave the prompt intact.
    mock.emitTabUpdated(11, { url: `${PAGE_ORIGIN}/step-2` });
    const stillThere = await ctrl.handlePasskeyMessage({ type: 'getPendingPasskeyPrompt' });
    assert.ok(stillThere.ok && 'prompt' in stillThere && stillThere.prompt !== null);

    // Cross-origin navigation settles cleanly to native and clears metadata + badge.
    mock.emitTabUpdated(11, { url: 'https://other.test/login' });
    const navReply = await pNav.waitForReply('req-nav');
    assert.deepEqual(navReply, {
      t: 'reply',
      requestId: 'req-nav',
      reply: { kind: 'fallback', reason: 'user_chose_native' },
    });
    assert.equal(mock.session.has(SESSION_PASSKEY_PROMPT), false);
    assert.deepEqual(mock.badgeCalls.at(-1), { text: '', tabId: 11 });

    // Case 2: bridge port disconnect settles pending prompt, clears badge + session metadata + timer.
    const pDisc = makePasskeyPort({ tab: { id: 12, url: PAGE_URL, active: true } });
    ctrl.handlePasskeyPort(pDisc.port);
    const discShown = mock.waitForStateChanged();
    pDisc.emit({
      t: 'create',
      requestId: 'req-disc',
      origin: PAGE_ORIGIN,
      options: {
        challenge: bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32))),
        rp: { id: 'example.test', name: 'Example' },
        user: { id: bytesToBase64Url(new Uint8Array([11, 12])), name: 'disc@example.test' },
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      },
    });
    await discShown;
    await mock.waitForBadge({ text: 'PK', tabId: 12 });
    assert.ok(mock.session.has(SESSION_PASSKEY_PROMPT));
    pDisc.port.disconnect();
    assert.deepEqual(await ctrl.handlePasskeyMessage({ type: 'getPendingPasskeyPrompt' }), {
      ok: true,
      prompt: null,
    });
    assert.equal(mock.session.has(SESSION_PASSKEY_PROMPT), false);
    assert.deepEqual(mock.badgeCalls.at(-1), { text: '', tabId: 12 });

    // Stale orphan session metadata left from a dead SW must be cleared on read.
    mock.session.set(SESSION_PASSKEY_PROMPT, {
      promptId: 'stale-id',
      rpId: 'example.test',
      origin: PAGE_ORIGIN,
      expiresAt: FIXED_NOW + 10_000,
    });
    assert.deepEqual(await ctrl.handlePasskeyMessage({ type: 'getPendingPasskeyPrompt' }), {
      ok: true,
      prompt: null,
    });
    assert.equal(mock.session.has(SESSION_PASSKEY_PROMPT), false);

    // Advancing past 60s must not trigger extra stateChanged or badge writes.
    const countBeforeTick = mock.stateChangedCount;
    const badgesBeforeTick = mock.badgeCalls.length;
    t.mock.timers.tick(60_000);
    assert.equal(mock.stateChangedCount, countBeforeTick);
    assert.equal(mock.badgeCalls.length, badgesBeforeTick);
  });

  it('ignores a late-rejecting deferred openPopup() after the passkey prompt already settled', async () => {
    let rejectOpenPopup!: (err: Error) => void;
    const mock = makeMockExt({
      openPopup: () =>
        new Promise<void>((_resolve, reject) => {
          rejectOpenPopup = reject;
        }),
    });
    await seedUnlocked(mock, []);
    await mock.ext.storage.local.set({
      [LOCAL_PASSKEY_SETTINGS]: { enabled: true, excludedSites: [] },
    });
    const ctrl = createBackgroundController(mock.ext, undefined, {
      coreAssetLoader: async () => assets,
      now: () => FIXED_NOW,
    });

    const p = makePasskeyPort({ tab: { id: 19, url: PAGE_URL, active: true } });
    ctrl.handlePasskeyPort(p.port);
    const shown = mock.waitForStateChanged();
    p.emit({
      t: 'create',
      requestId: 'req-late-reject',
      origin: PAGE_ORIGIN,
      options: {
        challenge: bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32))),
        rp: { id: 'example.test', name: 'Example' },
        user: { id: bytesToBase64Url(new Uint8Array([13, 14])), name: 'late@example.test' },
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      },
    });
    await shown;
    assert.equal(mock.openPopupCalls, 1);

    const pending = await ctrl.handlePasskeyMessage({ type: 'getPendingPasskeyPrompt' });
    assert.ok(pending.ok && 'prompt' in pending && pending.prompt);
    const resolved = await ctrl.handlePasskeyMessage({
      type: 'resolvePasskeyPrompt',
      promptId: pending.prompt.promptId,
      action: 'cancel',
    });
    assert.deepEqual(resolved, { ok: true, resolved: true });
    await p.waitForReply('req-late-reject');

    rejectOpenPopup(new Error('popup failed after settle'));
    await new Promise<void>((resolve) => setImmediate(resolve));
    assert.deepEqual(mock.badgeCalls, []);
  });

  async function encryptPasskeyCipher(
    id: string,
    userKey: Uint8Array,
    record: Fido2CredentialRecord,
    revisionDate: string,
  ): Promise<Record<string, unknown>> {
    const itemKey = randomBytes(64);
    const encOpt = async (v: string | null) => (v === null ? null : encryptV1(utf8ToBytes(v), itemKey));
    const entry = {
      credentialId: await encryptV1(utf8ToBytes(record.credentialId), itemKey),
      keyType: await encryptV1(utf8ToBytes(record.keyType), itemKey),
      keyAlgorithm: await encryptV1(utf8ToBytes(record.keyAlgorithm), itemKey),
      keyCurve: await encryptV1(utf8ToBytes(record.keyCurve), itemKey),
      keyValue: await encryptV1(utf8ToBytes(record.keyValue), itemKey),
      rpId: await encryptV1(utf8ToBytes(record.rpId), itemKey),
      userHandle: await encOpt(record.userHandle),
      userName: await encOpt(record.userName),
      counter: await encryptV1(utf8ToBytes(record.counter), itemKey),
      rpName: await encOpt(record.rpName),
      userDisplayName: await encOpt(record.userDisplayName),
      discoverable: await encryptV1(utf8ToBytes(record.discoverable), itemKey),
      creationDate: record.creationDate,
    };
    return {
      id,
      type: 1,
      revisionDate,
      key: await encryptV1(itemKey, userKey),
      name: await encryptV1(utf8ToBytes('Example App'), itemKey),
      login: {
        username: await encOpt(record.userName),
        password: null,
        uris: [{ uri: await encryptV1(utf8ToBytes(PAGE_ORIGIN), itemKey), match: null }],
        fido2Credentials: [entry],
      },
    };
  }

  async function decryptCipherCounter(
    cipher: Record<string, unknown>,
    userKey: Uint8Array,
  ): Promise<string> {
    const itemKey = await decryptV1(String(cipher.key), userKey);
    const login = cipher.login as { fido2Credentials: Array<Record<string, unknown>> };
    return decryptV1String(String(login.fido2Credentials[0]!.counter), itemKey);
  }

  function makeDeferred<T = void>() {
    let resolve!: (v: T | PromiseLike<T>) => void;
    const promise = new Promise<T>((r) => {
      resolve = r;
    });
    return { promise, resolve };
  }

  it('updates passkey assertion counter from PUT response and minimal reply without calling /api/sync', async () => {
    const created = await createPasskeyCredentialRecord({
      rpId: 'example.test',
      rpName: 'Example App',
      origin: PAGE_ORIGIN,
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      userHandle: new Uint8Array([1, 2, 3, 4]),
      userName: 'ada@example.test',
      userDisplayName: 'Ada',
      now: new Date('2026-01-01T00:00:00.000Z'),
    });
    const mock = makeMockExt();
    const userKey = await seedUnlocked(mock, []);
    const initialCipher = await encryptPasskeyCipher(
      'cipher-1',
      userKey,
      created.record,
      '2026-01-01T00:00:00.000Z',
    );
    const serverCiphers = new Map<string, Record<string, unknown>>([
      ['cipher-1', structuredClone(initialCipher)],
    ]);
    await mock.ext.storage.local.set({
      [LOCAL_SYNC_CACHE]: { syncedAt: FIXED_NOW, ciphers: [structuredClone(initialCipher)] },
      [LOCAL_PASSKEY_SETTINGS]: { enabled: true, excludedSites: [] },
    });

    let syncCalls = 0;
    let getCalls = 0;
    let putCalls = 0;
    let minimalPut = false;
    const fakeFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes('/api/sync')) {
        syncCalls++;
        return new Response(
          JSON.stringify({ ciphers: [...serverCiphers.values()], folders: [], collections: [] }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url.includes('/api/ciphers/cipher-1') && method === 'GET') {
        getCalls++;
        return new Response(JSON.stringify(serverCiphers.get('cipher-1')), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      if (url.includes('/api/ciphers/cipher-1') && method === 'PUT') {
        putCalls++;
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        const stored = {
          ...body,
          id: 'cipher-1',
          revisionDate: minimalPut ? body.revisionDate : '2026-01-01T00:00:05.000Z',
        };
        serverCiphers.set('cipher-1', stored);
        return new Response(
          JSON.stringify(minimalPut ? { id: 'cipher-1' } : stored),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response('{}', { status: 404, headers: { 'content-type': 'application/json' } });
    };

    const ctrl = createBackgroundController(mock.ext, fakeFetch, {
      coreAssetLoader: async () => assets,
      now: () => FIXED_NOW,
    });
    const p = makePasskeyPort();
    ctrl.handlePasskeyPort(p.port);

    // 1) Full PUT response updates both counter and revisionDate locally without /api/sync.
    const prompt1Shown = mock.waitForStateChanged();
    p.emit({
      t: 'get',
      requestId: 'req-cnt-1',
      origin: PAGE_ORIGIN,
      options: {
        challenge: bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32))),
        rpId: 'example.test',
      },
    });
    await prompt1Shown;
    const p1 = await ctrl.handlePasskeyMessage({ type: 'getPendingPasskeyPrompt' });
    assert.ok(p1.ok && 'prompt' in p1 && p1.prompt);
    await ctrl.handlePasskeyMessage({
      type: 'resolvePasskeyPrompt',
      promptId: p1.prompt.promptId,
      action: 'approve',
      credentialId: created.record.credentialId,
    });
    const reply1 = await p.waitForReply('req-cnt-1');
    assert.equal((reply1.reply as { kind: string }).kind, 'credential');
    assert.equal(syncCalls, 0);
    assert.equal(getCalls, 1);
    assert.equal(putCalls, 1);
    assert.equal(await decryptCipherCounter(serverCiphers.get('cipher-1')!, userKey), '1');
    const cache1 = (await mock.ext.storage.local.get(LOCAL_SYNC_CACHE))[LOCAL_SYNC_CACHE] as {
      ciphers: Array<Record<string, unknown>>;
    };
    assert.equal(cache1.ciphers[0]!.revisionDate, '2026-01-01T00:00:05.000Z');
    assert.equal(await decryptCipherCounter(cache1.ciphers[0]!, userKey), '1');

    // 2) Minimal `{ id }` PUT response still updates cached counter without /api/sync.
    minimalPut = true;
    const prompt2Shown = mock.waitForStateChanged();
    p.emit({
      t: 'get',
      requestId: 'req-cnt-2',
      origin: PAGE_ORIGIN,
      options: {
        challenge: bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32))),
        rpId: 'example.test',
      },
    });
    await prompt2Shown;
    const p2 = await ctrl.handlePasskeyMessage({ type: 'getPendingPasskeyPrompt' });
    assert.ok(p2.ok && 'prompt' in p2 && p2.prompt);
    await ctrl.handlePasskeyMessage({
      type: 'resolvePasskeyPrompt',
      promptId: p2.prompt.promptId,
      action: 'approve',
      credentialId: created.record.credentialId,
    });
    const reply2 = await p.waitForReply('req-cnt-2');
    assert.equal((reply2.reply as { kind: string }).kind, 'credential');
    assert.equal(syncCalls, 0);
    assert.equal(getCalls, 2);
    assert.equal(putCalls, 2);
    assert.equal(await decryptCipherCounter(serverCiphers.get('cipher-1')!, userKey), '2');
    const cache2 = (await mock.ext.storage.local.get(LOCAL_SYNC_CACHE))[LOCAL_SYNC_CACHE] as {
      ciphers: Array<Record<string, unknown>>;
    };
    assert.equal(await decryptCipherCounter(cache2.ciphers[0]!, userKey), '2');
  });

  it('skips PUT when server counter is already >= nextCounter and skips GET/PUT when cached counter is ahead', async () => {
    const created = await createPasskeyCredentialRecord({
      rpId: 'example.test',
      rpName: 'Example App',
      origin: PAGE_ORIGIN,
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      userHandle: new Uint8Array([5, 6, 7, 8]),
      userName: 'grace@example.test',
      now: new Date('2026-01-01T00:00:00.000Z'),
    });
    const mock = makeMockExt();
    const userKey = await seedUnlocked(mock, []);
    const cachedCounter0 = await encryptPasskeyCipher(
      'cipher-1',
      userKey,
      { ...created.record, counter: '0' },
      '2026-01-01T00:00:00.000Z',
    );
    const serverCounter5 = await encryptPasskeyCipher(
      'cipher-1',
      userKey,
      { ...created.record, counter: '5' },
      '2026-01-01T00:00:10.000Z',
    );
    const serverCiphers = new Map<string, Record<string, unknown>>([
      ['cipher-1', structuredClone(serverCounter5)],
    ]);
    await mock.ext.storage.local.set({
      [LOCAL_SYNC_CACHE]: { syncedAt: FIXED_NOW, ciphers: [structuredClone(cachedCounter0)] },
      [LOCAL_PASSKEY_SETTINGS]: { enabled: true, excludedSites: [] },
    });

    let syncCalls = 0;
    let getCalls = 0;
    let putCalls = 0;
    const fakeFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes('/api/sync')) {
        syncCalls++;
        return new Response(JSON.stringify({ ciphers: [] }), { status: 200 });
      }
      if (url.includes('/api/ciphers/cipher-1') && method === 'GET') {
        getCalls++;
        return new Response(JSON.stringify(serverCiphers.get('cipher-1')), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      if (url.includes('/api/ciphers/cipher-1') && method === 'PUT') {
        putCalls++;
        return new Response(JSON.stringify({ id: 'cipher-1' }), { status: 200 });
      }
      return new Response('{}', { status: 404 });
    };

    const ctrl = createBackgroundController(mock.ext, fakeFetch, {
      coreAssetLoader: async () => assets,
      now: () => FIXED_NOW,
    });
    const p = makePasskeyPort();
    ctrl.handlePasskeyPort(p.port);

    // 1) Server already has counter 5 while local cache has 0 -> skip PUT, keep server at 5, refresh local cache.
    const prompt1Shown = mock.waitForStateChanged();
    p.emit({
      t: 'get',
      requestId: 'req-srv-ahead',
      origin: PAGE_ORIGIN,
      options: {
        challenge: bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32))),
        rpId: 'example.test',
      },
    });
    await prompt1Shown;
    const p1 = await ctrl.handlePasskeyMessage({ type: 'getPendingPasskeyPrompt' });
    assert.ok(p1.ok && 'prompt' in p1 && p1.prompt);
    await ctrl.handlePasskeyMessage({
      type: 'resolvePasskeyPrompt',
      promptId: p1.prompt.promptId,
      action: 'approve',
      credentialId: created.record.credentialId,
    });
    const reply1 = await p.waitForReply('req-srv-ahead');
    assert.equal((reply1.reply as { kind: string }).kind, 'credential');
    assert.equal(getCalls, 1);
    assert.equal(putCalls, 0);
    assert.equal(syncCalls, 0);
    assert.equal(await decryptCipherCounter(serverCiphers.get('cipher-1')!, userKey), '5');
    const refreshed = (await mock.ext.storage.local.get(LOCAL_SYNC_CACHE))[LOCAL_SYNC_CACHE] as {
      ciphers: Array<Record<string, unknown>>;
    };
    assert.equal(await decryptCipherCounter(refreshed.ciphers[0]!, userKey), '5');

    // 2) Concurrent local cache bump ahead of snapshot counter -> skip both GET and PUT.
    const prompt2Shown = mock.waitForStateChanged();
    p.emit({
      t: 'get',
      requestId: 'req-cache-ahead',
      origin: PAGE_ORIGIN,
      options: {
        challenge: bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32))),
        rpId: 'example.test',
      },
    });
    await prompt2Shown;
    const p2 = await ctrl.handlePasskeyMessage({ type: 'getPendingPasskeyPrompt' });
    assert.ok(p2.ok && 'prompt' in p2 && p2.prompt);
    const cachedCounter9 = await encryptPasskeyCipher(
      'cipher-1',
      userKey,
      { ...created.record, counter: '9' },
      '2026-01-01T00:00:20.000Z',
    );
    await mock.ext.storage.local.set({
      [LOCAL_SYNC_CACHE]: { syncedAt: FIXED_NOW, ciphers: [cachedCounter9] },
    });
    await ctrl.handlePasskeyMessage({
      type: 'resolvePasskeyPrompt',
      promptId: p2.prompt.promptId,
      action: 'approve',
      credentialId: created.record.credentialId,
    });
    const reply2 = await p.waitForReply('req-cache-ahead');
    assert.equal((reply2.reply as { kind: string }).kind, 'credential');
    assert.equal(getCalls, 1);
    assert.equal(putCalls, 0);
    assert.equal(syncCalls, 0);
  });

  it('never PUTs passkey counter when vault locks while GET is in flight', async () => {
    const created = await createPasskeyCredentialRecord({
      rpId: 'example.test',
      rpName: 'Example App',
      origin: PAGE_ORIGIN,
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      userHandle: new Uint8Array([9, 10]),
      userName: 'lin@example.test',
      now: new Date('2026-01-01T00:00:00.000Z'),
    });
    const mock = makeMockExt();
    const userKey = await seedUnlocked(mock, []);
    const initialCipher = await encryptPasskeyCipher(
      'cipher-1',
      userKey,
      created.record,
      '2026-01-01T00:00:00.000Z',
    );
    await mock.ext.storage.local.set({
      [LOCAL_SYNC_CACHE]: { syncedAt: FIXED_NOW, ciphers: [structuredClone(initialCipher)] },
      [LOCAL_PASSKEY_SETTINGS]: { enabled: true, excludedSites: [] },
    });

    const getStarted = makeDeferred();
    const getGate = makeDeferred<Response>();
    let putCalls = 0;
    let syncCalls = 0;
    const fakeFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes('/api/sync')) {
        syncCalls++;
        return new Response('{}', { status: 200 });
      }
      if (url.includes('/api/ciphers/cipher-1') && method === 'GET') {
        getStarted.resolve();
        return getGate.promise;
      }
      if (url.includes('/api/ciphers/cipher-1') && method === 'PUT') {
        putCalls++;
        return new Response(JSON.stringify({ id: 'cipher-1' }), { status: 200 });
      }
      return new Response('{}', { status: 404 });
    };

    const ctrl = createBackgroundController(mock.ext, fakeFetch, {
      coreAssetLoader: async () => assets,
      now: () => FIXED_NOW,
    });
    const p = makePasskeyPort();
    ctrl.handlePasskeyPort(p.port);

    const promptShown = mock.waitForStateChanged();
    p.emit({
      t: 'get',
      requestId: 'req-lock-race',
      origin: PAGE_ORIGIN,
      options: {
        challenge: bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32))),
        rpId: 'example.test',
      },
    });
    await promptShown;
    const pending = await ctrl.handlePasskeyMessage({ type: 'getPendingPasskeyPrompt' });
    assert.ok(pending.ok && 'prompt' in pending && pending.prompt);
    await ctrl.handlePasskeyMessage({
      type: 'resolvePasskeyPrompt',
      promptId: pending.prompt.promptId,
      action: 'approve',
      credentialId: created.record.credentialId,
    });

    await getStarted.promise;
    await ctrl.handleMessage({ type: 'lock' });
    getGate.resolve(
      new Response(JSON.stringify(initialCipher), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
    );

    const reply = await p.waitForReply('req-lock-race');
    assert.equal((reply.reply as { kind: string }).kind, 'credential');
    assert.equal(putCalls, 0);
    assert.equal(syncCalls, 0);
  });

  it('fails softly on offline PUT without breaking the assertion reply or corrupting cached state', async () => {
    const created = await createPasskeyCredentialRecord({
      rpId: 'example.test',
      rpName: 'Example App',
      origin: PAGE_ORIGIN,
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      userHandle: new Uint8Array([11, 12]),
      userName: 'offline@example.test',
      now: new Date('2026-01-01T00:00:00.000Z'),
    });
    const mock = makeMockExt();
    const userKey = await seedUnlocked(mock, []);
    const initialCipher = await encryptPasskeyCipher(
      'cipher-1',
      userKey,
      created.record,
      '2026-01-01T00:00:00.000Z',
    );
    await mock.ext.storage.local.set({
      [LOCAL_SYNC_CACHE]: { syncedAt: FIXED_NOW, ciphers: [structuredClone(initialCipher)] },
      [LOCAL_PASSKEY_SETTINGS]: { enabled: true, excludedSites: [] },
    });

    let syncCalls = 0;
    const fakeFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.includes('/api/sync')) {
        syncCalls++;
        return new Response('{}', { status: 200 });
      }
      if (url.includes('/api/ciphers/cipher-1') && method === 'GET') {
        return new Response(JSON.stringify(initialCipher), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      if (url.includes('/api/ciphers/cipher-1') && method === 'PUT') {
        throw new TypeError('Failed to fetch');
      }
      return new Response('{}', { status: 404 });
    };

    const ctrl = createBackgroundController(mock.ext, fakeFetch, {
      coreAssetLoader: async () => assets,
      now: () => FIXED_NOW,
    });
    const p = makePasskeyPort();
    ctrl.handlePasskeyPort(p.port);

    const promptShown = mock.waitForStateChanged();
    p.emit({
      t: 'get',
      requestId: 'req-offline',
      origin: PAGE_ORIGIN,
      options: {
        challenge: bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32))),
        rpId: 'example.test',
      },
    });
    await promptShown;
    const pending = await ctrl.handlePasskeyMessage({ type: 'getPendingPasskeyPrompt' });
    assert.ok(pending.ok && 'prompt' in pending && pending.prompt);
    await ctrl.handlePasskeyMessage({
      type: 'resolvePasskeyPrompt',
      promptId: pending.prompt.promptId,
      action: 'approve',
      credentialId: created.record.credentialId,
    });

    const reply = await p.waitForReply('req-offline');
    assert.equal((reply.reply as { kind: string }).kind, 'credential');
    assert.equal(syncCalls, 0);
    const cacheAfter = (await mock.ext.storage.local.get(LOCAL_SYNC_CACHE))[LOCAL_SYNC_CACHE] as {
      ciphers: Array<Record<string, unknown>>;
    };
    assert.equal(await decryptCipherCounter(cacheAfter.ciphers[0]!, userKey), '0');
  });
});
