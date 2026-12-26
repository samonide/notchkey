import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createBackgroundController } from '../src/background/controller.js';
import { deriveMasterKey, stretchMasterKey, hashMasterPassword } from '../src/crypto/kdf.js';
import { encryptV1 } from '../src/crypto/enc-v1.js';
import { utf8ToBytes } from '../src/crypto/bytes.js';
import type { WebExtApi } from '../src/platform/ext.js';

function createMockExt() {
  const localData = new Map<string, unknown>();
  const sessionData = new Map<string, unknown>();
  const alarms = new Map<string, number>();

  const makeArea = (map: Map<string, unknown>) => ({
    async get(keys?: string | string[] | null) {
      const out: Record<string, unknown> = {};
      if (!keys) {
        for (const [k, v] of map) out[k] = structuredClone(v);
        return out;
      }
      const list = Array.isArray(keys) ? keys : [keys];
      for (const k of list) {
        if (map.has(k)) out[k] = structuredClone(map.get(k));
      }
      return out;
    },
    async set(items: Record<string, unknown>) {
      for (const [k, v] of Object.entries(items)) map.set(k, structuredClone(v));
    },
    async remove(keys: string | string[]) {
      const list = Array.isArray(keys) ? keys : [keys];
      for (const k of list) map.delete(k);
    },
    async clear() {
      map.clear();
    },
    async setAccessLevel() {},
  });

  const api: WebExtApi = {
    storage: { local: makeArea(localData), session: makeArea(sessionData) },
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

  return { api, localData, sessionData, alarms };
}

describe('Background security invariants (H3, H6, H7, M2)', () => {
  async function setupUnlockedAccount(
    fetchImpl: typeof fetch,
    overrides: { stayDuration?: '4h' | '12h' | '7d' | 'browser' } = {},
  ) {
    const email = 'alice@example.test';
    const pw = 'Master-Pass-123!';
    const kdf = { kdf: 0 as const, iterations: 5000 };
    const mk = await deriveMasterKey(pw, email, kdf);
    const stretched = await stretchMasterKey(mk);
    const loginHash = await hashMasterPassword(mk, pw);
    const userKey = new Uint8Array(64).fill(0x31);
    const wrappedUserKey = await encryptV1(userKey, stretched);
    const cipherName = await encryptV1(utf8ToBytes('Bank'), userKey);

    const mock = createMockExt();
    const ctrl = createBackgroundController(mock.api, fetchImpl);

    const res = await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email,
      masterPassword: pw,
      stayDuration: overrides.stayDuration ?? '12h',
    });
    assert.equal(res.ok, true);
    return { mock, ctrl, email, pw, kdf, loginHash, wrappedUserKey, cipherName };
  }

  it('M2: keeps accessToken only in storage.session and preserves verified prelogin KDF', async () => {
    const email = 'alice@example.test';
    const pw = 'Master-Pass-123!';
    const kdf = { kdf: 0 as const, iterations: 10000 };
    const mk = await deriveMasterKey(pw, email, kdf);
    const stretched = await stretchMasterKey(mk);
    const userKey = new Uint8Array(64).fill(0x31);
    const wrappedUserKey = await encryptV1(userKey, stretched);

    const fetchImpl: typeof fetch = async (input) => {
      const url = String(input);
      if (url.endsWith('/prelogin/password')) {
        return new Response(JSON.stringify({ kdf: 0, kdfIterations: 10000 }), {
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/connect/token')) {
        // Token reply intentionally omits KdfIterations — controller must keep verified 10000!
        return new Response(
          JSON.stringify({
            access_token: 'acc-secret-token',
            refresh_token: 'ref-secret-token',
            Key: wrappedUserKey,
          }),
          { headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(JSON.stringify({ profile: { key: wrappedUserKey }, ciphers: [] }), {
        headers: { 'Content-Type': 'application/json' },
      });
    };

    const mock = createMockExt();
    const ctrl = createBackgroundController(mock.api, fetchImpl);
    const res = await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email,
      masterPassword: pw,
      stayDuration: '12h',
    });
    assert.equal(res.ok, true);

    const acct = mock.localData.get('account') as Record<string, unknown>;
    assert.equal('accessToken' in acct, false, 'accessToken must not be stored in storage.local');
    assert.equal(acct.refreshToken, 'ref-secret-token');
    assert.deepEqual(acct.kdf, { kdf: 0, iterations: 10000 });
    assert.equal(mock.sessionData.get('accessToken'), 'acc-secret-token');
  });

  it('H6: setStayDuration on an expired session locks instead of resurrecting it', async () => {
    const email = 'alice@example.test';
    const pw = 'Master-Pass-123!';
    const mk = await deriveMasterKey(pw, email, { kdf: 0, iterations: 5000 });
    const stretched = await stretchMasterKey(mk);
    const wrappedUserKey = await encryptV1(new Uint8Array(64).fill(0x31), stretched);

    const fetchImpl: typeof fetch = async (input) => {
      const url = String(input);
      if (url.endsWith('/prelogin/password')) {
        return new Response(JSON.stringify({ kdf: 0, kdfIterations: 5000 }), {
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(
        JSON.stringify({ access_token: 'a1', refresh_token: 'r1', Key: wrappedUserKey }),
        { headers: { 'Content-Type': 'application/json' } },
      );
    };

    const { mock, ctrl } = await setupUnlockedAccount(fetchImpl);
    // Simulate clock passing lockAt
    mock.sessionData.set('lockAt', Date.now() - 5000);

    const res = await ctrl.handleMessage({ type: 'setStayDuration', stayDuration: '7d' });
    assert.equal(res.ok, true);
    if (res.ok) {
      assert.equal(res.state.screen, 'locked');
      assert.equal(res.state.lockReason?.kind, 'timeout');
    }
    assert.equal(mock.sessionData.has('userKeyB64'), false);
  });

  it('H3: sync completing after signOut must not write account/vault back to storage.local', async () => {
    const email = 'alice@example.test';
    const pw = 'Master-Pass-123!';
    const mk = await deriveMasterKey(pw, email, { kdf: 0, iterations: 5000 });
    const stretched = await stretchMasterKey(mk);
    const wrappedUserKey = await encryptV1(new Uint8Array(64).fill(0x31), stretched);

    let releaseSync!: () => void;
    const syncGate = new Promise<void>((r) => {
      releaseSync = r;
    });

    const fetchImpl: typeof fetch = async (input) => {
      const url = String(input);
      if (url.endsWith('/prelogin/password')) {
        return new Response(JSON.stringify({ kdf: 0, kdfIterations: 5000 }), {
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/connect/token')) {
        return new Response(
          JSON.stringify({ access_token: 'a1', refresh_token: 'r1', Key: wrappedUserKey }),
          { headers: { 'Content-Type': 'application/json' } },
        );
      }
      await syncGate;
      return new Response(
        JSON.stringify({ profile: { key: wrappedUserKey }, ciphers: [{ id: 'c1', type: 1 }] }),
        { headers: { 'Content-Type': 'application/json' } },
      );
    };

    const { mock, ctrl } = await setupUnlockedAccount(fetchImpl);
    const syncPromise = ctrl.handleMessage({ type: 'sync' });
    // Sign out while sync is in flight
    await ctrl.handleMessage({ type: 'signOut' });
    releaseSync();
    await syncPromise;

    assert.equal(mock.localData.has('account'), false, 'stale sync must not restore account');
    assert.equal(mock.localData.has('syncCache'), false, 'stale sync must not write syncCache');
    assert.equal(mock.sessionData.has('userKeyB64'), false);
  });

  it('H3: handleSync rejects expired session and locks immediately', async () => {
    const email = 'alice@example.test';
    const pw = 'Master-Pass-123!';
    const mk = await deriveMasterKey(pw, email, { kdf: 0, iterations: 5000 });
    const stretched = await stretchMasterKey(mk);
    const wrappedUserKey = await encryptV1(new Uint8Array(64).fill(0x31), stretched);
    let syncCalled = false;

    const fetchImpl: typeof fetch = async (input) => {
      const url = String(input);
      if (url.endsWith('/prelogin/password')) {
        return new Response(JSON.stringify({ kdf: 0, kdfIterations: 5000 }), {
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/connect/token')) {
        return new Response(
          JSON.stringify({ access_token: 'a1', refresh_token: 'r1', Key: wrappedUserKey }),
          { headers: { 'Content-Type': 'application/json' } },
        );
      }
      syncCalled = true;
      return new Response(JSON.stringify({ profile: { key: wrappedUserKey }, ciphers: [] }), {
        headers: { 'Content-Type': 'application/json' },
      });
    };

    const { mock, ctrl } = await setupUnlockedAccount(fetchImpl);
    mock.sessionData.set('lockAt', Date.now() - 1000);
    const res = await ctrl.handleMessage({ type: 'sync' });
    assert.equal(syncCalled, false, 'sync must not run on an expired session');
    assert.equal(res.ok, true);
    if (res.ok) assert.equal(res.state.screen, 'locked');
  });

  it('H7: performSync keeps verified wrappedUserKey when server sends a different unverified profile.key', async () => {
    const email = 'alice@example.test';
    const pw = 'Master-Pass-123!';
    const mk = await deriveMasterKey(pw, email, { kdf: 0, iterations: 5000 });
    const stretched = await stretchMasterKey(mk);
    const wrappedUserKey = await encryptV1(new Uint8Array(64).fill(0x31), stretched);
    const rogueKey = '2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';

    const fetchImpl: typeof fetch = async (input) => {
      const url = String(input);
      if (url.endsWith('/prelogin/password')) {
        return new Response(JSON.stringify({ kdf: 0, kdfIterations: 5000 }), {
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/connect/token')) {
        return new Response(
          JSON.stringify({ access_token: 'a1', refresh_token: 'r1', Key: wrappedUserKey }),
          { headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(JSON.stringify({ profile: { key: rogueKey }, ciphers: [] }), {
        headers: { 'Content-Type': 'application/json' },
      });
    };

    const { mock, ctrl } = await setupUnlockedAccount(fetchImpl);
    const res = await ctrl.handleMessage({ type: 'sync' });
    assert.equal(res.ok, true);
    const acct = mock.localData.get('account') as { wrappedUserKey: string };
    assert.equal(acct.wrappedUserKey, wrappedUserKey, 'unverified profile.key must not overwrite stored key');
    if (res.ok) {
      assert.equal(res.state.keyRotationWarning, true);
    }
  });
});
