import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { createBackgroundController } from '../src/background/controller.js';
import { bytesToBase64, randomBytes } from '../src/crypto/bytes.js';
import { encryptV1 } from '../src/crypto/enc-v1.js';
import { bytesToBase64Url } from '../src/passkeys/cbor-webauthn.js';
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

function makeMockExt(opts?: { tabUrl?: string }) {
  const local = new Map<string, unknown>();
  const session = new Map<string, unknown>();
  const registered = new Map<string, Record<string, unknown>>();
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
    tabs: {
      async query() {
        return [{ id: 1, url: tabUrl, active: true, windowId: 1 }];
      },
      async get(tabId: number) {
        return { id: tabId, url: tabUrl, active: true, windowId: 1 };
      },
      onRemoved: { addListener() {} },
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
      async sendMessage<T = unknown>() { return undefined as T; },
      onMessage: { addListener() {} },
    },
  };

  return { ext, local, session, registered };
}

function makePasskeyPort(senderOverrides?: Partial<ExtSender>) {
  const sent: Array<Record<string, unknown>> = [];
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
      sent.push(msg as Record<string, unknown>);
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
    } finally {
      g.window = prevWin;
      g.chrome = prevChrome;
      g.browser = prevBrowser;
      if (prevGuard === undefined) delete g[guardSym];
      else g[guardSym] = prevGuard;
    }
  });
});
