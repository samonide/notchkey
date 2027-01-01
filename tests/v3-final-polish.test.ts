import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { createBackgroundController } from '../src/background/controller.js';
import {
  FILL_CARD_MSG,
  installCardIdentityFillListener,
  type MinimalMessageSender,
} from '../src/content/card-identity-fill.js';
import { bytesToBase64, randomBytes, utf8ToBytes } from '../src/crypto/bytes.js';
import { encryptV1 } from '../src/crypto/enc-v1.js';
import type { UnwrappedUserKey } from '../src/crypto/vault.js';
import type { TabInfo, WebExtApi } from '../src/platform/ext.js';
import { LOCAL_ACCOUNT, LOCAL_SYNC_CACHE } from '../src/platform/storage-keys.js';
import type { StoredAccount } from '../src/types/vault.js';

const BASE = 'https://vault.example.test';
const TOKEN = 'polish-token-xyz';
const TEST_CARD_NUMBER = '4242424242424242';

const jsonRes = (data: unknown, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json' },
  });

function createMockExt(opts?: {
  tabs?: TabInfo[];
  sendMessageImpl?: (tabId: number, msg: unknown, options?: { frameId?: number }) => Promise<unknown>;
  executeScriptImpl?: (injection: Record<string, unknown>) => Promise<Array<{ result?: unknown }>>;
}) {
  const local = new Map<string, unknown>();
  const session = new Map<string, unknown>();
  const tabList = opts?.tabs ?? [{ id: 42, url: 'https://shop.example.test/checkout', active: true }];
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
    permissions: { async contains() { return false; }, async request() { return false; } },
    tabs: {
      async query() { return tabList; },
      async get(tabId: number) {
        const found = tabList.find((t) => t.id === tabId);
        if (!found) throw new Error('missing tab');
        return found;
      },
      async sendMessage(tabId: number, msg: unknown, options?: { frameId?: number }) {
        if (opts?.sendMessageImpl) return opts.sendMessageImpl(tabId, msg, options);
        return { ok: true };
      },
    } as unknown as WebExtApi['tabs'],
    ...(opts?.executeScriptImpl
      ? {
          scripting: {
            executeScript: opts.executeScriptImpl as unknown as NonNullable<WebExtApi['scripting']>['executeScript'],
          },
        }
      : {}),
    runtime: {
      id: 'mock-ext-id',
      getURL: (p) => `chrome-extension://mock-ext-id/${p}`,
      async sendMessage<T = unknown>() { return undefined as T; },
      onMessage: { addListener() {} },
    },
  };
  return { ext, local, session };
}

async function seedUnlockedVault(
  mock: ReturnType<typeof createMockExt>,
  now: number,
  opts?: {
    userKey?: UnwrappedUserKey;
    accessToken?: string | null;
    ciphers?: Array<Record<string, unknown>>;
  },
) {
  const userKey: UnwrappedUserKey = opts?.userKey ?? { version: 1, rawKey: randomBytes(64) };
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
    [LOCAL_SYNC_CACHE]: {
      syncedAt: now,
      ciphers: opts?.ciphers ?? [],
    },
  });
  await mock.ext.storage.session.set({
    userKeyB64: bytesToBase64(userKey.rawKey),
    userKeyVersion: userKey.version,
    accessToken: opts?.accessToken === undefined ? TOKEN : opts.accessToken,
    lockAt: now + 60_000,
    stayDuration: '12h',
  });
  return { userKey };
}

describe('v3 final polish regression tests', () => {
  it('falls back to top-frame ISOLATED executeScript when tabs.sendMessage has no receiver', async () => {
    const now = Date.now();
    const userKey: UnwrappedUserKey = { version: 1, rawKey: randomBytes(64) };
    const itemKey = randomBytes(64);
    const enc = (s: string) => encryptV1(utf8ToBytes(s), itemKey);
    const cardCipher: Record<string, unknown> = {
      id: 'card-fallback-1',
      type: 3,
      key: await encryptV1(itemKey, userKey.rawKey),
      name: await enc('Fallback Card'),
      card: {
        cardholderName: await enc('Ada Lovelace'),
        brand: await enc('Visa'),
        number: await enc(TEST_CARD_NUMBER),
        expMonth: await enc('10'),
        expYear: await enc('2029'),
        code: await enc('123'),
      },
    };

    let injected = false;
    let sendCalls = 0;
    const injections: Array<Record<string, unknown>> = [];
    const sentMessages: Array<{ tabId: number; msg: unknown; options?: { frameId?: number } }> = [];

    const mock = createMockExt({
      sendMessageImpl: async (tabId, msg, options) => {
        sendCalls++;
        if (!injected) {
          throw new Error('Could not establish connection. Receiving end does not exist.');
        }
        sentMessages.push({ tabId, msg, options });
        return { ok: true, filledCount: 1, skippedCount: 0 };
      },
      executeScriptImpl: async (injection) => {
        injections.push(injection);
        injected = true;
        return [{ result: undefined }];
      },
    });
    await seedUnlockedVault(mock, now, { userKey, accessToken: null, ciphers: [cardCipher] });

    const ctrl = createBackgroundController(mock.ext, (async () => jsonRes({})) as typeof fetch, {
      now: () => now,
    });
    const res = await ctrl.handleSaveItemsMessage({
      type: 'fillCardItem',
      itemId: 'card-fallback-1',
      tabId: 42,
    });

    assert.deepEqual(res, { ok: true, tabId: 42, origin: 'https://shop.example.test' });
    assert.equal(sendCalls, 2);
    assert.equal(injections.length, 1);
    assert.deepEqual(injections[0]!.target, { tabId: 42, frameIds: [0] });
    assert.equal(injections[0]!.world, 'ISOLATED');
    assert.deepEqual(injections[0]!.files, ['content-card-fill.js']);
    assert.equal(sentMessages.length, 1);
    assert.deepEqual(sentMessages[0]!.options, { frameId: 0 });
    assert.equal((sentMessages[0]!.msg as { type: string }).type, FILL_CARD_MSG);
  });

  it('triggers handleSync after importCommit only when items or folders were created and vault stays unlocked', async () => {
    const now = Date.now();
    const mock = createMockExt();
    await seedUnlockedVault(mock, now);

    let syncCalls = 0;
    const ctrl = createBackgroundController(
      mock.ext,
      (async (input, init) => {
        const url = String(input);
        const method = init?.method ?? 'GET';
        if (url.endsWith('/api/sync')) {
          syncCalls++;
          return jsonRes({ ciphers: [], profile: {}, folders: [] });
        }
        if (url.endsWith('/api/folders') && method === 'POST') {
          const body = JSON.parse(String(init?.body)) as { name: string };
          return jsonRes({ id: 'fld-1', name: body.name });
        }
        if (url.endsWith('/api/ciphers') && method === 'POST') {
          return jsonRes({ id: 'imp-1' });
        }
        return jsonRes({}, 404);
      }) as typeof fetch,
      { now: () => now },
    );

    // 1) Created 1 folder + 1 item -> must trigger sync automatically (folder create sync + importCommit sync).
    const okRes = await ctrl.handleToolMessage({
      type: 'importCommit',
      format: 'bitwarden-csv',
      raw: 'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nWork,0,login,Portal,n,,0,https://portal.example.test/,ada@example.test,ImportSecret!2027,\n',
    });
    assert.equal(okRes.ok, true);
    const syncsAfterCreate = syncCalls;
    assert.ok(syncsAfterCreate >= 2, `Expected folder + post-import sync calls, got ${syncsAfterCreate}`);

    // 2) Zero items and zero folders created -> must NOT trigger an extra sync.
    const emptyRes = await ctrl.handleToolMessage({
      type: 'importCommit',
      format: 'bitwarden-csv',
      raw: 'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n',
    });
    assert.equal(emptyRes.ok, true);
    assert.equal(syncCalls, syncsAfterCreate);

    // 3) Item-only import (0 folders created) -> must trigger post-import sync!
    const itemOnlyRes = await ctrl.handleToolMessage({
      type: 'importCommit',
      format: 'chrome-csv',
      raw: 'name,url,username,password\nSolo,https://solo.example.test/,ada@example.test,SoloSecret!2027\n',
    });
    assert.equal(itemOnlyRes.ok, true);
    assert.equal(syncCalls, syncsAfterCreate + 1);
  });

  it('rejects card/identity fill runtime messages with missing or mismatched sender.id', () => {
    type MsgListener = (
      raw: unknown,
      sender: MinimalMessageSender,
      sendResponse: (r?: unknown) => void,
    ) => boolean | void;
    let listener: MsgListener | undefined;
    const runtime = {
      id: 'ext-expected-id',
      onMessage: {
        addListener(cb: MsgListener) {
          listener = cb;
        },
      },
    };
    const fakeDoc = {
      querySelectorAll: () => [],
    } as unknown as Document;

    installCardIdentityFillListener(runtime, fakeDoc);
    if (!listener) throw new Error('Expected listener to be registered');
    const cb: MsgListener = listener;

    let replies = 0;
    const sendResponse = () => {
      replies++;
    };
    const msg = { type: FILL_CARD_MSG, data: { number: TEST_CARD_NUMBER } };

    // Missing sender.id must be rejected.
    assert.equal(cb(msg, {}, sendResponse), false);
    assert.equal(cb(msg, { id: undefined }, sendResponse), false);
    // Mismatched sender.id must be rejected.
    assert.equal(cb(msg, { id: 'other-ext-id' }, sendResponse), false);
    assert.equal(replies, 0);

    // Matching sender.id is accepted.
    cb(msg, { id: 'ext-expected-id' }, sendResponse);
    assert.equal(replies, 1);
  });
});
