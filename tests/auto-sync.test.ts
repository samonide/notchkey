import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  ALARM_AUTO_SYNC,
  AUTO_SYNC_INTERVAL_MINUTES,
  AUTO_SYNC_STALE_MS,
  createBackgroundController,
} from '../src/background/controller.js';
import { utf8ToBytes } from '../src/crypto/bytes.js';
import { encryptV1 } from '../src/crypto/enc-v1.js';
import { deriveMasterKey, hashMasterPassword, stretchMasterKey } from '../src/crypto/kdf.js';
import type { WebExtApi } from '../src/platform/ext.js';
import type { KdfParams } from '../src/types/vault.js';

const TEST_URL = 'https://vault.example.test';
const TEST_EMAIL = 'autosync@example.test';
const TEST_PW = 'CorrectHorseBattery-2026!';
const TEST_PIN = '482910';
const TEST_KDF: KdfParams = { kdf: 0, iterations: 600_000 };

function createMockExt() {
  const localData = new Map<string, unknown>();
  const sessionData = new Map<string, unknown>();
  const alarms = new Map<string, { when?: number; delayInMinutes?: number; periodInMinutes?: number }>();
  const stateChangedEvents: Array<{ source?: string; originId?: string }> = [];

  const api = {
    storage: {
      local: {
        async get(keys?: string | string[] | null) {
          const out: Record<string, unknown> = {};
          if (!keys) {
            for (const [k, v] of localData) out[k] = structuredClone(v);
            return out;
          }
          for (const k of Array.isArray(keys) ? keys : [keys]) {
            if (localData.has(k)) out[k] = structuredClone(localData.get(k));
          }
          return out;
        },
        async set(items: Record<string, unknown>) {
          for (const [k, v] of Object.entries(items)) localData.set(k, structuredClone(v));
        },
        async remove(keys: string | string[]) {
          for (const k of Array.isArray(keys) ? keys : [keys]) localData.delete(k);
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
          for (const k of Array.isArray(keys) ? keys : [keys]) {
            if (sessionData.has(k)) out[k] = structuredClone(sessionData.get(k));
          }
          return out;
        },
        async set(items: Record<string, unknown>) {
          for (const [k, v] of Object.entries(items)) sessionData.set(k, structuredClone(v));
        },
        async remove(keys: string | string[]) {
          for (const k of Array.isArray(keys) ? keys : [keys]) sessionData.delete(k);
        },
        async clear() {
          sessionData.clear();
        },
        async setAccessLevel() {},
      },
    },
    alarms: {
      async create(
        name: string,
        info: { when?: number; delayInMinutes?: number; periodInMinutes?: number },
      ) {
        alarms.set(name, info);
      },
      async clear(name: string) {
        return alarms.delete(name);
      },
      onAlarm: { addListener() {} },
    },
    permissions: {
      async contains() {
        return true;
      },
    },
    tabs: {
      async query() {
        return [];
      },
      async get() {
        throw new Error('no tab');
      },
    },
    runtime: {
      id: 'abcdefghijklmnop',
      getURL: (p: string) => `chrome-extension://abcdefghijklmnop/${p}`,
      sendMessage: async (msg: unknown) => {
        if (msg && typeof msg === 'object' && (msg as { type?: string }).type === 'stateChanged') {
          const ev = msg as { source?: string; originId?: string };
          stateChangedEvents.push({ source: ev.source, originId: ev.originId });
        }
        return undefined;
      },
      onMessage: { addListener() {} },
      onConnect: { addListener() {} },
    },
  } as unknown as WebExtApi;

  return { api, localData, sessionData, alarms, stateChangedEvents };
}

async function makeFixture() {
  const mk = await deriveMasterKey(TEST_PW, TEST_EMAIL, TEST_KDF);
  const stretched = await stretchMasterKey(mk);
  const userKey = new Uint8Array(64);
  for (let i = 0; i < 64; i++) userKey[i] = (i * 17 + 3) & 0xff;
  const wrappedUserKey = await encryptV1(userKey, stretched);
  const expectedHash = await hashMasterPassword(mk, TEST_PW);
  const encName = await encryptV1(utf8ToBytes('Synced Login'), userKey);
  const ciphers = [
    {
      id: 'login-1',
      type: 1,
      name: encName,
      login: {},
    },
  ];
  return { wrappedUserKey, expectedHash, ciphers };
}

function makeMockServer(
  fx: Awaited<ReturnType<typeof makeFixture>>,
  opts: {
    onSync?: (callNum: number) => Promise<Response> | Response;
    onRefresh?: () => Response;
  } = {},
) {
  let syncCalls = 0;
  const fetchImpl: typeof fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input.toString();
    if (url.endsWith('/identity/accounts/prelogin')) {
      return new Response(JSON.stringify({ kdf: TEST_KDF.kdf, kdfIterations: TEST_KDF.iterations }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    if (url.endsWith('/identity/connect/token')) {
      const body = String(init?.body ?? '');
      const params = new URLSearchParams(body);
      if (params.get('grant_type') === 'password' && params.get('password') !== fx.expectedHash) {
        return new Response(JSON.stringify({ error: 'invalid_grant' }), { status: 400 });
      }
      if (params.get('grant_type') === 'refresh_token' && opts.onRefresh) {
        return opts.onRefresh();
      }
      return new Response(
        JSON.stringify({
          access_token: 'tok-access-1',
          refresh_token: 'tok-refresh-1',
          expires_in: 3600,
          Key: fx.wrappedUserKey,
          Kdf: TEST_KDF.kdf,
          KdfIterations: TEST_KDF.iterations,
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }
    if (url.endsWith('/api/sync')) {
      syncCalls++;
      if (opts.onSync) return opts.onSync(syncCalls);
      return new Response(
        JSON.stringify({ profile: { key: fx.wrappedUserKey }, ciphers: fx.ciphers }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }
    return new Response('not found', { status: 404 });
  }) as typeof fetch;

  return { fetchImpl, getSyncCalls: () => syncCalls };
}

describe('auto-sync alarm and throttled sync-on-open', () => {
  it('schedules ALARM_AUTO_SYNC on connect/unlock/unlockWithPin and clears on lock/signOut/resetLocal', async () => {
    const fx = await makeFixture();
    const mock = createMockExt();
    const server = makeMockServer(fx);
    const now = Date.now();
    const ctrl = createBackgroundController(mock.api, server.fetchImpl, { now: () => now });

    const connected = await ctrl.handleMessage({
      type: 'connect',
      serverUrl: TEST_URL,
      email: TEST_EMAIL,
      masterPassword: TEST_PW,
      stayDuration: '4h',
    });
    assert.equal(connected.ok, true);
    assert.deepEqual(mock.alarms.get(ALARM_AUTO_SYNC), { periodInMinutes: AUTO_SYNC_INTERVAL_MINUTES });
    assert.equal(AUTO_SYNC_INTERVAL_MINUTES, 20);

    // Set PIN while unlocked so we can verify unlockWithPin too.
    const pinSet = await ctrl.handleMessage({
      type: 'setPin',
      masterPassword: TEST_PW,
      pin: TEST_PIN,
      lockOnRestart: false,
    });
    assert.equal(pinSet.ok, true);

    await ctrl.handleMessage({ type: 'lock' });
    assert.equal(mock.alarms.has(ALARM_AUTO_SYNC), false);

    const unlocked = await ctrl.handleMessage({
      type: 'unlock',
      masterPassword: TEST_PW,
      stayDuration: '4h',
    });
    assert.equal(unlocked.ok, true);
    assert.deepEqual(mock.alarms.get(ALARM_AUTO_SYNC), { periodInMinutes: AUTO_SYNC_INTERVAL_MINUTES });

    await ctrl.handleMessage({ type: 'lock' });
    assert.equal(mock.alarms.has(ALARM_AUTO_SYNC), false);

    const pinUnlocked = await ctrl.handleMessage({ type: 'unlockWithPin', pin: TEST_PIN });
    assert.equal(pinUnlocked.ok, true);
    assert.deepEqual(mock.alarms.get(ALARM_AUTO_SYNC), { periodInMinutes: AUTO_SYNC_INTERVAL_MINUTES });

    await ctrl.handleMessage({ type: 'signOut' });
    assert.equal(mock.alarms.has(ALARM_AUTO_SYNC), false);

    await ctrl.handleMessage({
      type: 'connect',
      serverUrl: TEST_URL,
      email: TEST_EMAIL,
      masterPassword: TEST_PW,
      stayDuration: '4h',
    });
    assert.equal(mock.alarms.has(ALARM_AUTO_SYNC), true);

    await ctrl.handleMessage({ type: 'resetLocal' });
    assert.equal(mock.alarms.has(ALARM_AUTO_SYNC), false);
  });

  it('ALARM_AUTO_SYNC syncs quietly when unlocked, no-ops and clears when locked, and handles transient offline quietly', async () => {
    const fx = await makeFixture();
    const mock = createMockExt();
    let failMode: 'none' | 'offline' | 'session_ended' = 'none';
    const server = makeMockServer(fx, {
      onSync: () => {
        if (failMode === 'offline') throw new TypeError('Failed to fetch');
        if (failMode === 'session_ended') {
          return new Response(JSON.stringify({ message: 'Unauthorized' }), {
            status: 401,
            headers: { 'content-type': 'application/json' },
          });
        }
        return new Response(
          JSON.stringify({ profile: { key: fx.wrappedUserKey }, ciphers: fx.ciphers }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      },
      onRefresh: () => {
        if (failMode === 'session_ended') {
          return new Response(JSON.stringify({ error: 'invalid_grant' }), {
            status: 400,
            headers: { 'content-type': 'application/json' },
          });
        }
        return new Response(
          JSON.stringify({
            access_token: 'tok-access-2',
            refresh_token: 'tok-refresh-2',
            expires_in: 3600,
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      },
    });
    let now = Date.now();
    const ctrl = createBackgroundController(mock.api, server.fetchImpl, { now: () => now });

    await ctrl.handleMessage({
      type: 'connect',
      serverUrl: TEST_URL,
      email: TEST_EMAIL,
      masterPassword: TEST_PW,
      stayDuration: '4h',
    });
    await ctrl.handleMessage({ type: 'sync' });
    const afterInitial = server.getSyncCalls();

    // Alarm while unlocked runs sync.
    now += 20 * 60 * 1000;
    mock.stateChangedEvents.length = 0;
    await ctrl.handleAlarm(ALARM_AUTO_SYNC);
    assert.equal(server.getSyncCalls(), afterInitial + 1);
    assert.equal((await ctrl.handleMessage({ type: 'getState' })).state?.syncedAt, now);

    // Transient offline during periodic alarm does not surface an offline banner.
    failMode = 'offline';
    mock.stateChangedEvents.length = 0;
    await ctrl.handleAlarm(ALARM_AUTO_SYNC);
    assert.equal(server.getSyncCalls(), afterInitial + 2);
    const afterOffline = await ctrl.handleMessage({ type: 'getState' });
    assert.equal(afterOffline.state?.screen, 'unlocked');
    assert.equal(afterOffline.state?.offline, false);
    assert.equal(afterOffline.state?.serverNote, null);
    assert.equal(mock.stateChangedEvents.length, 0);

    // session_ended during periodic alarm still locks cleanly, clears alarm, and notifies.
    failMode = 'session_ended';
    mock.stateChangedEvents.length = 0;
    await ctrl.handleAlarm(ALARM_AUTO_SYNC);
    assert.equal((await ctrl.handleMessage({ type: 'getState' })).state?.screen, 'locked');
    assert.equal(mock.alarms.has(ALARM_AUTO_SYNC), false);
    assert.ok(mock.stateChangedEvents.length >= 1);

    // Lock: firing ALARM_AUTO_SYNC is a fail-closed no-op and clears stale alarm.
    failMode = 'none';
    await ctrl.handleMessage({ type: 'unlock', masterPassword: TEST_PW, stayDuration: '4h' });
    await ctrl.handleMessage({ type: 'lock' });
    mock.alarms.set(ALARM_AUTO_SYNC, { periodInMinutes: AUTO_SYNC_INTERVAL_MINUTES });
    const callsBeforeLockedAlarm = server.getSyncCalls();
    await ctrl.handleAlarm(ALARM_AUTO_SYNC);
    assert.equal(server.getSyncCalls(), callsBeforeLockedAlarm);
    assert.equal(mock.alarms.has(ALARM_AUTO_SYNC), false);

    // Unlocked again, then expired when alarm fires -> locks cleanly without network sync.
    await ctrl.handleMessage({
      type: 'unlock',
      masterPassword: TEST_PW,
      stayDuration: '4h',
    });
    now += 5 * 60 * 60 * 1000;
    const callsBeforeExpired = server.getSyncCalls();
    await ctrl.handleAlarm(ALARM_AUTO_SYNC);
    assert.equal(server.getSyncCalls(), callsBeforeExpired);
    assert.equal((await ctrl.handleMessage({ type: 'getState' })).state?.screen, 'locked');
    assert.equal(mock.alarms.has(ALARM_AUTO_SYNC), false);
  });

  it('sync with ifStaleMs skips fresh vaults, syncs stale vaults, preserves forced sync, and deduplicates concurrent calls', async () => {
    const fx = await makeFixture();
    const mock = createMockExt();
    const hold: { release: (() => void) | null; notifyEntered: (() => void) | null } = {
      release: null,
      notifyEntered: null,
    };
    let holdNext = false;
    const server = makeMockServer(fx, {
      onSync: async () => {
        if (holdNext) {
          holdNext = false;
          hold.notifyEntered?.();
          await new Promise<void>((resolve) => {
            hold.release = resolve;
          });
        }
        return new Response(
          JSON.stringify({ profile: { key: fx.wrappedUserKey }, ciphers: fx.ciphers }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      },
    });
    let now = Date.now();
    const ctrl = createBackgroundController(mock.api, server.fetchImpl, { now: () => now });

    await ctrl.handleMessage({
      type: 'connect',
      serverUrl: TEST_URL,
      email: TEST_EMAIL,
      masterPassword: TEST_PW,
      stayDuration: '4h',
    });
    await ctrl.handleMessage({ type: 'sync' });
    const baseCalls = server.getSyncCalls();

    // Fresh (< ifStaleMs): no network call.
    now += AUTO_SYNC_STALE_MS - 1;
    const freshRes = await ctrl.handleMessage({ type: 'sync', ifStaleMs: AUTO_SYNC_STALE_MS });
    assert.equal(freshRes.ok, true);
    assert.equal(server.getSyncCalls(), baseCalls);

    // Forced sync without ifStaleMs always runs immediately.
    const forcedRes = await ctrl.handleMessage({ type: 'sync' });
    assert.equal(forcedRes.ok, true);
    assert.equal(server.getSyncCalls(), baseCalls + 1);

    // Stale (>= ifStaleMs): runs sync and deduplicates concurrent requests into one fetch.
    now += AUTO_SYNC_STALE_MS;
    holdNext = true;
    const fetchEntered = new Promise<void>((resolve) => {
      hold.notifyEntered = resolve;
    });
    const p1 = ctrl.handleMessage({ type: 'sync', ifStaleMs: AUTO_SYNC_STALE_MS });
    const p2 = ctrl.handleMessage({ type: 'sync', ifStaleMs: AUTO_SYNC_STALE_MS });
    await fetchEntered;
    assert.equal(server.getSyncCalls(), baseCalls + 2);
    hold.release?.();
    const [r1, r2] = await Promise.all([p1, p2]);
    assert.equal(r1.ok, true);
    assert.equal(r2.ok, true);
    assert.equal(server.getSyncCalls(), baseCalls + 2);
  });

  it('wires throttled sync-on-open in popup and open/visibilitychange in dashboard', () => {
    const root = path.resolve(import.meta.dirname, '..', '..');
    const popupSrc = fs.readFileSync(path.join(root, 'src', 'popup', 'index.ts'), 'utf8');
    const tabSrc = fs.readFileSync(path.join(root, 'src', 'tab', 'index.ts'), 'utf8');

    assert.match(popupSrc, /if \(!res\.state\.syncing\)[\s\S]{0,400}type:\s*'sync',\s*syncOriginId:\s*POPUP_ORIGIN_ID,\s*ifStaleMs:\s*5\s*\*\s*60\s*\*\s*1000/);
    assert.match(tabSrc, /function maybeSyncIfStale\(\)[\s\S]{0,400}ui\.state\.screen !== 'unlocked' \|\| ui\.state\.syncing[\s\S]{0,400}ifStaleMs:\s*AUTO_SYNC_STALE_MS/);
    assert.match(tabSrc, /document\.addEventListener\('visibilitychange',\s*\(\)\s*=>\s*\{\s*if \(!document\.hidden\) maybeSyncIfStale\(\);\s*\}\)/);
    assert.match(tabSrc, /void refreshState\(true\)\.then\(\(\) => maybeSyncIfStale\(\)\);/);
  });
});
