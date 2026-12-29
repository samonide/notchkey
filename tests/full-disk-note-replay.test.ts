// Failing replay (spike only): handleUnlock fails saveLocal on a full disk, then a later
// saveLocal succeeds (in performSync or late deferredRefresh) and clears SESSION_NOTE even
// though the new stay time and/or account record were never written to disk.
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { createBackgroundController } from '../src/background/controller.js';
import { utf8ToBytes } from '../src/crypto/bytes.js';
import { encryptV1 } from '../src/crypto/enc-v1.js';
import { deriveMasterKey, hashMasterPassword, stretchMasterKey } from '../src/crypto/kdf.js';
import type { WebExtApi } from '../src/platform/ext.js';
import type { BgResponse } from '../src/types/messages.js';
import type { KdfParams, StoredAccount, StoredPrefs } from '../src/types/vault.js';

function createMockExt(onLocalSet?: (items: Record<string, unknown>) => void) {
  const localData = new Map<string, unknown>();
  const sessionData = new Map<string, unknown>();
  const alarms = new Map<string, number>();

  const api: WebExtApi = {
    storage: {
      local: {
        async get(keys?: string | string[] | null) {
          const out: Record<string, unknown> = {};
          if (!keys) {
            for (const [k, v] of localData) out[k] = structuredClone(v);
            return out;
          }
          const list = Array.isArray(keys) ? keys : [keys];
          for (const k of list) {
            if (localData.has(k)) out[k] = structuredClone(localData.get(k));
          }
          return out;
        },
        async set(items: Record<string, unknown>) {
          onLocalSet?.(items);
          for (const [k, v] of Object.entries(items)) localData.set(k, structuredClone(v));
        },
        async remove(keys: string | string[]) {
          const list = Array.isArray(keys) ? keys : [keys];
          for (const k of list) localData.delete(k);
        },
        async clear() {
          localData.clear();
        },
      },
      session: {
        async get(keys?: string | string[] | null) {
          const out: Record<string, unknown> = {};
          if (!keys) {
            for (const [k, v] of sessionData) out[k] = structuredClone(v);
            return out;
          }
          const list = Array.isArray(keys) ? keys : [keys];
          for (const k of list) {
            if (sessionData.has(k)) out[k] = structuredClone(sessionData.get(k));
          }
          return out;
        },
        async set(items: Record<string, unknown>) {
          for (const [k, v] of Object.entries(items)) sessionData.set(k, structuredClone(v));
        },
        async remove(keys: string | string[]) {
          const list = Array.isArray(keys) ? keys : [keys];
          for (const k of list) sessionData.delete(k);
        },
        async clear() {
          sessionData.clear();
        },
        async setAccessLevel() {},
      },
    },
    alarms: {
      async create(name, info) {
        if (info.when) alarms.set(name, info.when);
      },
      async clear(name) {
        return alarms.delete(name);
      },
      onAlarm: { addListener() {} },
    },
    permissions: {
      async contains() {
        return true;
      },
      async request() {
        return true;
      },
    },
    runtime: {
      id: 'test-ext',
      getURL: (p: string) => `chrome-extension://test-ext/${p}`,
      sendMessage: async () => undefined as never,
      onMessage: { addListener() {} },
    },
  };

  return { api, localData, sessionData };
}

async function makeAccountFixture(pw: string, email: string, iterations: number) {
  const kdf: KdfParams = { kdf: 0, iterations };
  const mk = await deriveMasterKey(pw, email, kdf);
  const stretched = await stretchMasterKey(mk);
  const loginHash = await hashMasterPassword(mk, pw);
  const userKey = new Uint8Array(64).fill(0x31);
  const wrappedUserKey = await encryptV1(userKey, stretched);
  const cipherName = await encryptV1(utf8ToBytes('Bank'), userKey);
  return { email, pw, kdf, loginHash, userKey, wrappedUserKey, cipherName };
}

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });

describe('Full-disk note cleared while unlock changes are still unsaved (replay)', () => {
  it('Path 1: performSync clears SESSION_NOTE after handleUnlock saveLocal failed (new stayDuration, kdf, wrappedUserKey, refreshToken unsaved)', async () => {
    const oldFx = await makeAccountFixture('Old-Pass-123!', 'alice@example.test', 600_000);
    const newFx = await makeAccountFixture('New-Pass-456!', 'alice@example.test', 600_001);
    let serverFx = oldFx;
    let failUnlockSave = false;
    let refreshToken = 'refresh-v1';

    const mock = createMockExt((items) => {
      if (failUnlockSave && 'account' in items && 'prefs' in items) {
        failUnlockSave = false;
        throw new Error('QuotaExceededError');
      }
    });

    const fetchImpl: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.endsWith('/prelogin/password')) {
        return json({ kdf: serverFx.kdf.kdf, kdfIterations: serverFx.kdf.iterations });
      }
      if (url.endsWith('/identity/connect/token')) {
        const params = new URLSearchParams(String(init?.body ?? ''));
        if (params.get('grant_type') === 'refresh_token') {
          return json({ error: 'invalid_grant' }, 400);
        }
        return json({
          access_token: 'access-v2',
          refresh_token: refreshToken,
          Key: serverFx.wrappedUserKey,
          Kdf: serverFx.kdf.kdf,
          KdfIterations: serverFx.kdf.iterations,
        });
      }
      if (url.endsWith('/api/sync')) {
        return json({
          ciphers: [{ id: 'c1', type: 1, name: serverFx.cipherName, login: {} }],
        });
      }
      throw new Error(`unexpected fetch: ${url}`);
    };

    const ctrl = createBackgroundController(mock.api, fetchImpl, { fastCheckMs: 50 });
    const connect = await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: oldFx.email,
      masterPassword: oldFx.pw,
      stayDuration: '12h',
    });
    assert.equal(connect.ok, true, `connect failed: ${JSON.stringify(connect)}`);
    await ctrl.handleMessage({ type: 'lock' });

    const savedBefore = mock.localData.get('account') as StoredAccount;
    const savedRefreshBefore = savedBefore.encryptedRefreshToken;

    // Rotate server password/KDF/key/refresh token, fail handleUnlock's saveLocal, allow performSync's saveLocal.
    serverFx = newFx;
    refreshToken = 'refresh-v2';
    failUnlockSave = true;

    const unlock = (await ctrl.handleMessage({
      type: 'unlock',
      masterPassword: newFx.pw,
      stayDuration: '4h',
    })) as Extract<BgResponse, { ok: true }>;
    assert.equal(unlock.ok, true);
    assert.equal(unlock.state.screen, 'unlocked');
    assert.equal(unlock.state.stayDuration, '4h');

    const prefsAfter = mock.localData.get('prefs') as StoredPrefs;
    const acctAfter = mock.localData.get('account') as StoredAccount;
    const nothingLeftUnsaved =
      prefsAfter.stayDuration === '4h' &&
      acctAfter.kdf.iterations === 600_001 &&
      acctAfter.wrappedUserKey === newFx.wrappedUserKey &&
      acctAfter.encryptedRefreshToken !== savedRefreshBefore;

    assert.ok(
      nothingLeftUnsaved || unlock.state.serverNote?.kind === 'problem',
      `serverNote disappeared (${JSON.stringify(unlock.state.serverNote)}) while unlock changes stayed unsaved: stay=${prefsAfter.stayDuration}, kdf=${acctAfter.kdf.iterations}, keyUpdated=${acctAfter.wrappedUserKey === newFx.wrappedUserKey}, refreshUpdated=${acctAfter.encryptedRefreshToken !== savedRefreshBefore}`,
    );
  });

  it('Path 2: late deferredRefresh clears SESSION_NOTE with noteAfter=null after handleUnlock saveLocal failed (new stayDuration and account changes unsaved)', async () => {
    const fx = await makeAccountFixture('Master-Pass-123!', 'alice@example.test', 600_000);
    let failUnlockSave = false;
    let releaseRefresh!: () => void;
    const refreshGate = new Promise<void>((r) => {
      releaseRefresh = r;
    });

    const mock = createMockExt((items) => {
      if (failUnlockSave && 'account' in items && 'prefs' in items) {
        failUnlockSave = false;
        throw new Error('QuotaExceededError');
      }
    });

    let tokenCalls = 0;
    const fetchImpl: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.endsWith('/prelogin/password')) {
        return json({ kdf: fx.kdf.kdf, kdfIterations: fx.kdf.iterations });
      }
      if (url.endsWith('/identity/connect/token')) {
        tokenCalls++;
        const params = new URLSearchParams(String(init?.body ?? ''));
        if (params.get('grant_type') === 'refresh_token') {
          await refreshGate;
          return json({
            access_token: 'access-late',
            refresh_token: 'refresh-late',
            Key: fx.wrappedUserKey,
            Kdf: fx.kdf.kdf,
            KdfIterations: fx.kdf.iterations,
          });
        }
        return json({
          access_token: 'access-v1',
          refresh_token: 'refresh-v1',
          Key: fx.wrappedUserKey,
          Kdf: fx.kdf.kdf,
          KdfIterations: fx.kdf.iterations,
        });
      }
      if (url.endsWith('/api/sync')) {
        return json({
          ciphers: [{ id: 'c1', type: 1, name: fx.cipherName, login: {} }],
        });
      }
      throw new Error(`unexpected fetch: ${url}`);
    };

    const ctrl = createBackgroundController(mock.api, fetchImpl, { fastCheckMs: 30 });
    const connect2 = await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '12h',
    });
    assert.equal(connect2.ok, true, `connect2 failed: ${JSON.stringify(connect2)}`);
    const sync2 = await ctrl.handleMessage({ type: 'sync' });
    assert.equal(sync2.ok, true, `sync2 failed: ${JSON.stringify(sync2)}`);
    await ctrl.handleMessage({ type: 'lock' });

    failUnlockSave = true;
    try {
      const unlock = (await ctrl.handleMessage({
        type: 'unlock',
        masterPassword: fx.pw,
        stayDuration: '4h',
      })) as Extract<BgResponse, { ok: true }>;
      assert.equal(unlock.ok, true);
      assert.equal(unlock.state.screen, 'unlocked');
      assert.equal(unlock.state.stayDuration, '4h');
      const prefsOnUnlock = mock.localData.get('prefs') as StoredPrefs;
      assert.ok(
        prefsOnUnlock.stayDuration === '4h' || unlock.state.serverNote?.kind === 'problem',
        'unlock must either save stayDuration or open with the disk note',
      );
      assert.ok(tokenCalls >= 2, 'refresh request should have been triggered');

      // Now the late token refresh finishes and its saveLocal({ account }) succeeds.
      releaseRefresh();
      await new Promise((r) => setTimeout(r, 100));

      const after = (await ctrl.handleMessage({ type: 'getState' })) as Extract<BgResponse, { ok: true }>;
      const prefsAfter = mock.localData.get('prefs') as StoredPrefs;

      assert.ok(
        prefsAfter.stayDuration === '4h' || after.state.serverNote?.kind === 'problem',
        `serverNote disappeared (${JSON.stringify(after.state.serverNote)}) after late refresh while stayDuration stayed ${prefsAfter.stayDuration} on disk`,
      );
    } finally {
      releaseRefresh();
    }
  });

  it('Path 3: background restarted between failed unlock saveLocal and next good sync clears SESSION_NOTE while unlock changes stay unsaved', async () => {
    const oldFx = await makeAccountFixture('Old-Pass-123!', 'alice@example.test', 600_000);
    const newFx = await makeAccountFixture('New-Pass-456!', 'alice@example.test', 600_001);
    let serverFx = oldFx;
    let failUnlockSave = false;
    let failNextSyncSave = false;
    let refreshToken = 'refresh-v1';

    const mock = createMockExt((items) => {
      if (failUnlockSave && 'account' in items && 'prefs' in items) {
        failUnlockSave = false;
        throw new Error('QuotaExceededError');
      }
      if (failNextSyncSave && 'syncCache' in items) {
        failNextSyncSave = false;
        throw new Error('QuotaExceededError');
      }
    });

    const fetchImpl: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.endsWith('/prelogin/password')) {
        return json({ kdf: serverFx.kdf.kdf, kdfIterations: serverFx.kdf.iterations });
      }
      if (url.endsWith('/identity/connect/token')) {
        const params = new URLSearchParams(String(init?.body ?? ''));
        if (params.get('grant_type') === 'refresh_token') {
          return json({ error: 'invalid_grant' }, 400);
        }
        return json({
          access_token: 'access-v2',
          refresh_token: refreshToken,
          Key: serverFx.wrappedUserKey,
          Kdf: serverFx.kdf.kdf,
          KdfIterations: serverFx.kdf.iterations,
        });
      }
      if (url.endsWith('/api/sync')) {
        return json({
          ciphers: [{ id: 'c1', type: 1, name: serverFx.cipherName, login: {} }],
        });
      }
      throw new Error(`unexpected fetch: ${url}`);
    };

    const ctrl1 = createBackgroundController(mock.api, fetchImpl, { fastCheckMs: 50 });
    await ctrl1.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: oldFx.email,
      masterPassword: oldFx.pw,
      stayDuration: '12h',
    });
    await ctrl1.handleMessage({ type: 'lock' });

    serverFx = newFx;
    refreshToken = 'refresh-v2';
    failUnlockSave = true;
    failNextSyncSave = true;
    const unlock = (await ctrl1.handleMessage({
      type: 'unlock',
      masterPassword: newFx.pw,
      stayDuration: '4h',
    })) as Extract<BgResponse, { ok: true }>;
    assert.equal(unlock.ok, true);
    assert.equal(unlock.state.serverNote?.kind, 'problem');

    // Simulate background restart (new controller instance, same storage.local & storage.session).
    const ctrl2 = createBackgroundController(mock.api, fetchImpl, { fastCheckMs: 50 });
    const syncAfter = (await ctrl2.handleMessage({ type: 'sync' })) as Extract<BgResponse, { ok: true }>;
    assert.equal(syncAfter.ok, true);

    const prefsAfter = mock.localData.get('prefs') as StoredPrefs;
    const acctAfter = mock.localData.get('account') as StoredAccount;
    const nothingLeftUnsaved =
      prefsAfter.stayDuration === '4h' &&
      acctAfter.kdf.iterations === 600_001 &&
      acctAfter.wrappedUserKey === newFx.wrappedUserKey;

    assert.ok(
      nothingLeftUnsaved || syncAfter.state.serverNote?.kind === 'problem',
      `serverNote disappeared (${JSON.stringify(syncAfter.state.serverNote)}) after background restart while stay=${prefsAfter.stayDuration}, kdf=${acctAfter.kdf.iterations}`,
    );
  });

  it('Path 4: lock and unlock between failed unlock saveLocal and next good sync clears SESSION_NOTE while unlock changes stay unsaved', async () => {
    const oldFx = await makeAccountFixture('Old-Pass-123!', 'alice@example.test', 600_000);
    const newFx = await makeAccountFixture('New-Pass-456!', 'alice@example.test', 600_001);
    let serverFx = oldFx;
    let failUnlockSave = false;
    let failNextSyncSave = false;

    const mock = createMockExt((items) => {
      if (failUnlockSave && 'account' in items && 'prefs' in items) {
        failUnlockSave = false;
        throw new Error('QuotaExceededError');
      }
      if (failNextSyncSave && 'syncCache' in items) {
        failNextSyncSave = false;
        throw new Error('QuotaExceededError');
      }
    });

    const fetchImpl: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.endsWith('/prelogin/password')) {
        return json({ kdf: serverFx.kdf.kdf, kdfIterations: serverFx.kdf.iterations });
      }
      if (url.endsWith('/identity/connect/token')) {
        const params = new URLSearchParams(String(init?.body ?? ''));
        if (params.get('grant_type') === 'refresh_token') {
          return json({ error: 'invalid_grant' }, 400);
        }
        return json({
          access_token: 'access-v2',
          refresh_token: 'refresh-v2',
          Key: serverFx.wrappedUserKey,
          Kdf: serverFx.kdf.kdf,
          KdfIterations: serverFx.kdf.iterations,
        });
      }
      if (url.endsWith('/api/sync')) {
        return json({
          ciphers: [{ id: 'c1', type: 1, name: serverFx.cipherName, login: {} }],
        });
      }
      throw new Error(`unexpected fetch: ${url}`);
    };

    const ctrl = createBackgroundController(mock.api, fetchImpl, { fastCheckMs: 50 });
    await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: oldFx.email,
      masterPassword: oldFx.pw,
      stayDuration: '12h',
    });
    await ctrl.handleMessage({ type: 'lock' });

    // First unlock changes password/KDF/stayTime on a full disk (fails saveLocal).
    serverFx = newFx;
    failUnlockSave = true;
    failNextSyncSave = true;
    const unlock1 = (await ctrl.handleMessage({
      type: 'unlock',
      masterPassword: newFx.pw,
      stayDuration: '4h',
    })) as Extract<BgResponse, { ok: true }>;
    assert.equal(unlock1.ok, true);
    assert.equal(unlock1.state.serverNote?.kind, 'problem');

    // Lock, then unlock again with the same account/stayTime while syncCache write succeeds.
    await ctrl.handleMessage({ type: 'lock' });
    failUnlockSave = true;
    const unlock2 = (await ctrl.handleMessage({
      type: 'unlock',
      masterPassword: newFx.pw,
      stayDuration: '4h',
    })) as Extract<BgResponse, { ok: true }>;
    assert.equal(unlock2.ok, true);

    const prefsAfter = mock.localData.get('prefs') as StoredPrefs;
    const acctAfter = mock.localData.get('account') as StoredAccount;
    const nothingLeftUnsaved =
      prefsAfter.stayDuration === '4h' &&
      acctAfter.kdf.iterations === 600_001 &&
      acctAfter.wrappedUserKey === newFx.wrappedUserKey;

    assert.ok(
      nothingLeftUnsaved || unlock2.state.serverNote?.kind === 'problem',
      `serverNote disappeared (${JSON.stringify(unlock2.state.serverNote)}) after lock+unlock while stay=${prefsAfter.stayDuration}, kdf=${acctAfter.kdf.iterations}`,
    );
  });
});
