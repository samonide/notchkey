import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createBackgroundController } from '../src/background/controller.js';
import { bytesToBase64, utf8ToBytes } from '../src/crypto/bytes.js';
import { encryptV1 } from '../src/crypto/enc-v1.js';
import { deriveMasterKey, hashMasterPassword, stretchMasterKey } from '../src/crypto/kdf.js';
import { isValidPinWrapRecord } from '../src/crypto/pin.js';
import { OPFS_PIN_WIPE_FILE } from '../src/platform/opfs.js';
import {
  LOCAL_ACCOUNT,
  LOCAL_LOCK_REASON,
  LOCAL_PIN_META,
  LOCAL_PIN_WRAP,
  SESSION_PIN_WRAP,
} from '../src/platform/storage-keys.js';
import type { WebExtApi } from '../src/platform/ext.js';
import type { KdfParams, StoredAccount } from '../src/types/vault.js';

const TEST_URL = 'https://vault.example.test';
const TEST_EMAIL = 'pin-user@example.test';
const TEST_PW = 'CorrectHorseBattery-2026!';
const TEST_PIN = '482910';
const TEST_PIN_2 = '951753!';
const TEST_KDF: KdfParams = { kdf: 0, iterations: 600_000 };
const REPROMPT_ITEM_ID = 'reprompt-login-1';
const REPROMPT_SECRET = 'SuperSecretPassword!99';

function createMockOpfs() {
  const files = new Map<string, string>();
  function notFound(name: string): Error {
    const err = new Error(`File not found: ${name}`);
    err.name = 'NotFoundError';
    return err;
  }
  function makeHandle(name: string): FileSystemFileHandle {
    let curName = name;
    return {
      kind: 'file' as const,
      get name() {
        return curName;
      },
      async getFile() {
        if (!files.has(curName)) throw notFound(curName);
        return new File([files.get(curName)!], curName);
      },
      async createWritable() {
        let buf = '';
        return {
          async write(chunk: unknown) {
            buf += typeof chunk === 'string' ? chunk : String(chunk);
          },
          async close() {
            files.set(curName, buf);
          },
          async abort() {},
        } as unknown as FileSystemWritableFileStream;
      },
      async move(newName: string) {
        if (!files.has(curName)) throw notFound(curName);
        files.set(newName, files.get(curName)!);
        files.delete(curName);
        curName = newName;
      },
      async isSameEntry(other: FileSystemHandle) {
        return other.name === curName;
      },
    } as unknown as FileSystemFileHandle;
  }
  const root = {
    kind: 'directory' as const,
    name: '',
    async getFileHandle(name: string, opts?: { create?: boolean }) {
      if (!files.has(name)) {
        if (opts?.create) files.set(name, '');
        else throw notFound(name);
      }
      return makeHandle(name);
    },
    async removeEntry(name: string) {
      if (!files.has(name)) throw notFound(name);
      files.delete(name);
    },
    async *keys() {
      yield* [...files.keys()];
    },
  } as unknown as FileSystemDirectoryHandle;
  return { files, root };
}

async function withMockChromeOpfs<T>(
  root: FileSystemDirectoryHandle,
  fn: () => Promise<T>,
): Promise<T> {
  const prev = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  Object.defineProperty(globalThis, 'navigator', {
    configurable: true,
    value: { storage: { getDirectory: async () => root } },
  });
  try {
    return await fn();
  } finally {
    if (prev) Object.defineProperty(globalThis, 'navigator', prev);
    else delete (globalThis as Record<string, unknown>).navigator;
  }
}

interface StorageHooks {
  onLocalSet?: (items: Record<string, unknown>) => Promise<void> | void;
  onLocalRemove?: (keys: string | string[]) => Promise<void> | void;
  onSessionSet?: (items: Record<string, unknown>) => Promise<void> | void;
}

function createMockExt(hooks: StorageHooks = {}) {
  const localData = new Map<string, unknown>();
  const sessionData = new Map<string, unknown>();
  const alarms = new Map<string, { when?: number }>();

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
          await hooks.onLocalSet?.(items);
          for (const [k, v] of Object.entries(items)) localData.set(k, structuredClone(v));
        },
        async remove(keys: string | string[]) {
          await hooks.onLocalRemove?.(keys);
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
          await hooks.onSessionSet?.(items);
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
      async create(name: string, info: { when?: number }) {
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
      sendMessage: async () => undefined,
      onMessage: { addListener() {} },
      onConnect: { addListener() {} },
    },
  } as unknown as WebExtApi;

  return { api, localData, sessionData, alarms };
}

async function makeFixture() {
  const mk = await deriveMasterKey(TEST_PW, TEST_EMAIL, TEST_KDF);
  const stretched = await stretchMasterKey(mk);
  const userKey = new Uint8Array(64);
  for (let i = 0; i < 64; i++) userKey[i] = (i * 19 + 5) & 0xff;
  const wrappedUserKey = await encryptV1(userKey, stretched);
  const expectedHash = await hashMasterPassword(mk, TEST_PW);
  const encKey = userKey.subarray(0, 32);
  const encName = await encryptV1(utf8ToBytes('Bank Reprompt'), userKey);
  const encUser = await encryptV1(utf8ToBytes('alice'), userKey);
  const encPass = await encryptV1(utf8ToBytes(REPROMPT_SECRET), userKey);
  const encUri = await encryptV1(utf8ToBytes('https://bank.example.test'), userKey);
  void encKey;

  const ciphers = [
    {
      id: REPROMPT_ITEM_ID,
      type: 1,
      reprompt: 1,
      name: encName,
      login: {
        username: encUser,
        password: encPass,
        uris: [{ uri: encUri, match: 0 }],
      },
    },
  ];
  return { userKey, wrappedUserKey, expectedHash, ciphers };
}

function makeFetch(fx: Awaited<ReturnType<typeof makeFixture>>): typeof fetch {
  return (async (input: RequestInfo | URL, init?: RequestInit) => {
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
      if (params.get('grant_type') === 'password') {
        if (params.get('password') !== fx.expectedHash) {
          return new Response(JSON.stringify({ error: 'invalid_grant' }), { status: 400 });
        }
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
      return new Response(
        JSON.stringify({ profile: { key: fx.wrappedUserKey }, ciphers: fx.ciphers }),
        {
          status: 200,
          headers: { 'content-type': 'application/json' },
        },
      );
    }
    return new Response('not found', { status: 404 });
  }) as typeof fetch;
}

async function connectUnlocked(
  ctrl: ReturnType<typeof createBackgroundController>,
  stayDuration: '4h' | '12h' | '7d' | 'browser' = '4h',
) {
  let conn = await ctrl.handleMessage({
    type: 'connect',
    serverUrl: TEST_URL,
    email: TEST_EMAIL,
    masterPassword: TEST_PW,
    stayDuration,
  });
  assert.equal(conn.ok, true);
  if (conn.state?.screen === 'syncing') {
    conn = await ctrl.handleMessage({ type: 'sync' });
    assert.equal(conn.ok, true);
  }
  assert.equal(conn.state?.screen, 'unlocked');
  assert.equal(conn.state?.pinAvailable, false);
  assert.equal(conn.state?.pinConfigured, false);
  assert.equal(conn.state?.pinLockOnRestart, true);
}

describe('PIN setup, mode toggle, lock preservation, and sign-out cleanup', () => {
  it('validates master password and PIN rules, stores wrap only in session mode, and preserves on lock', async () => {
    const fx = await makeFixture();
    const mock = createMockExt();
    const opfs = createMockOpfs();
    await withMockChromeOpfs(opfs.root, async () => {
      const ctrl = createBackgroundController(mock.api, makeFetch(fx), {
        repromptBackoffMs: [0, 0, 0],
      });
      await connectUnlocked(ctrl, '4h');

      // Reject <5 chars and whitespace-only
      const shortRes = await ctrl.handleMessage({
        type: 'setPin',
        masterPassword: TEST_PW,
        pin: '1234',
        lockOnRestart: true,
      });
      assert.equal(shortRes.ok, false);
      if (!shortRes.ok) {
        assert.equal(shortRes.errorCode, 'pin_too_short');
        assert.equal(shortRes.error, 'Use a PIN with at least 5 characters.');
      }

      const wsRes = await ctrl.handleMessage({
        type: 'setPin',
        masterPassword: TEST_PW,
        pin: '      ',
        lockOnRestart: true,
      });
      assert.equal(wsRes.ok, false);
      if (!wsRes.ok) assert.equal(wsRes.errorCode, 'pin_whitespace');

      // Reject wrong master password
      const wrongMp = await ctrl.handleMessage({
        type: 'setPin',
        masterPassword: 'WrongPassword!',
        pin: TEST_PIN,
        lockOnRestart: true,
      });
      assert.equal(wrongMp.ok, false);
      if (!wrongMp.ok) assert.equal(wrongMp.errorCode, 'wrong_password');
      assert.equal(mock.sessionData.has(SESSION_PIN_WRAP), false);
      assert.equal(mock.localData.has(LOCAL_PIN_WRAP), false);

      // Set PIN in session mode (default lockOnRestart: true)
      const setRes = await ctrl.handleMessage({
        type: 'setPin',
        masterPassword: TEST_PW,
        pin: TEST_PIN,
        lockOnRestart: true,
      });
      assert.equal(setRes.ok, true);
      assert.equal(setRes.state?.pinAvailable, true);
      assert.equal(setRes.state?.pinConfigured, true);
      assert.equal(setRes.state?.pinLockOnRestart, true);

      const sessWrap = mock.sessionData.get(SESSION_PIN_WRAP);
      assert.equal(isValidPinWrapRecord(sessWrap), true);
      assert.equal(mock.localData.has(LOCAL_PIN_WRAP), false);
      assert.deepEqual((mock.localData.get(LOCAL_PIN_META) as { lockMode: string }).lockMode, 'session');

      // Confirm zero plaintext PIN or raw key in local storage, PIN wrap, or snapshot
      const dump = JSON.stringify({
        local: Object.fromEntries(mock.localData),
        pinWrap: sessWrap,
        state: setRes.state,
      });
      assert.ok(!dump.includes(TEST_PIN));
      assert.ok(!dump.includes(bytesToBase64(fx.userKey)));
      assert.ok(!('pinWrap' in (setRes.state ?? {})));

      // Manual lock preserves session PIN wrap and clears the open user key
      const locked = await ctrl.handleMessage({ type: 'lock' });
      assert.equal(locked.ok, true);
      assert.equal(locked.state?.screen, 'locked');
      assert.equal(locked.state?.pinAvailable, true);
      assert.equal(locked.state?.pinConfigured, true);
      assert.equal(mock.sessionData.has(SESSION_PIN_WRAP), true);
      const lockedDump = JSON.stringify({
        local: Object.fromEntries(mock.localData),
        session: Object.fromEntries(mock.sessionData),
        state: locked.state,
      });
      assert.ok(!lockedDump.includes(TEST_PIN));
      assert.ok(!lockedDump.includes(bytesToBase64(fx.userKey)));

      // Simulate browser restart: session cleared -> pinAvailable false, pinConfigured true
      mock.sessionData.clear();
      const afterRestart = await ctrl.handleMessage({ type: 'getState' });
      assert.equal(afterRestart.ok, true);
      assert.equal(afterRestart.state?.pinAvailable, false);
      assert.equal(afterRestart.state?.pinConfigured, true);
      assert.equal(afterRestart.state?.pinLockOnRestart, true);
    });
  });

  it('toggles lockOnRestart ON <-> OFF requiring master password and moves record cleanly', async () => {
    const fx = await makeFixture();
    const mock = createMockExt();
    const opfs = createMockOpfs();
    await withMockChromeOpfs(opfs.root, async () => {
      const ctrl = createBackgroundController(mock.api, makeFetch(fx), {
        repromptBackoffMs: [0, 0, 0],
      });
      await connectUnlocked(ctrl);

      // Set session mode first
      assert.equal(
        (await ctrl.handleMessage({
          type: 'setPin',
          masterPassword: TEST_PW,
          pin: TEST_PIN,
          lockOnRestart: true,
        })).ok,
        true,
      );
      assert.equal(mock.sessionData.has(SESSION_PIN_WRAP), true);
      assert.equal(mock.localData.has(LOCAL_PIN_WRAP), false);

      // Wrong master password fails and keeps old placement
      const badToggle = await ctrl.handleMessage({
        type: 'setPin',
        masterPassword: 'nope',
        pin: TEST_PIN_2,
        lockOnRestart: false,
      });
      assert.equal(badToggle.ok, false);
      assert.equal(mock.sessionData.has(SESSION_PIN_WRAP), true);
      assert.equal(mock.localData.has(LOCAL_PIN_WRAP), false);

      // Toggle OFF -> persistent (local only)
      const toLocal = await ctrl.handleMessage({
        type: 'setPin',
        masterPassword: TEST_PW,
        pin: TEST_PIN_2,
        lockOnRestart: false,
      });
      assert.equal(toLocal.ok, true);
      assert.equal(toLocal.state?.pinLockOnRestart, false);
      assert.equal(mock.sessionData.has(SESSION_PIN_WRAP), false);
      assert.equal(mock.localData.has(LOCAL_PIN_WRAP), true);

      // Toggle ON -> session only
      const toSess = await ctrl.handleMessage({
        type: 'setPin',
        masterPassword: TEST_PW,
        pin: TEST_PIN,
        lockOnRestart: true,
      });
      assert.equal(toSess.ok, true);
      assert.equal(toSess.state?.pinLockOnRestart, true);
      assert.equal(mock.sessionData.has(SESSION_PIN_WRAP), true);
      assert.equal(mock.localData.has(LOCAL_PIN_WRAP), false);

      // removePin requires master password and clears everything
      const badRm = await ctrl.handleMessage({ type: 'removePin', masterPassword: 'nope' });
      assert.equal(badRm.ok, false);
      assert.equal(mock.sessionData.has(SESSION_PIN_WRAP), true);

      const rm = await ctrl.handleMessage({ type: 'removePin', masterPassword: TEST_PW });
      assert.equal(rm.ok, true);
      assert.equal(rm.state?.pinAvailable, false);
      assert.equal(rm.state?.pinConfigured, false);
      assert.equal(mock.sessionData.has(SESSION_PIN_WRAP), false);
      assert.equal(mock.localData.has(LOCAL_PIN_WRAP), false);
      assert.equal(mock.localData.has(LOCAL_PIN_META), false);
    });
  });

  it('keeps previous PIN setting if target storage write fails', async () => {
    const fx = await makeFixture();
    let failLocalPinWrite = false;
    const mock = createMockExt({
      onLocalSet(items) {
        if (failLocalPinWrite && LOCAL_PIN_WRAP in items) {
          throw new Error('QuotaExceededError');
        }
      },
    });
    const opfs = createMockOpfs();
    await withMockChromeOpfs(opfs.root, async () => {
      const ctrl = createBackgroundController(mock.api, makeFetch(fx), {
        repromptBackoffMs: [0, 0, 0],
      });
      await connectUnlocked(ctrl);

      assert.equal(
        (await ctrl.handleMessage({
          type: 'setPin',
          masterPassword: TEST_PW,
          pin: TEST_PIN,
          lockOnRestart: true,
        })).ok,
        true,
      );
      failLocalPinWrite = true;
      const failed = await ctrl.handleMessage({
        type: 'setPin',
        masterPassword: TEST_PW,
        pin: TEST_PIN_2,
        lockOnRestart: false,
      });
      assert.equal(failed.ok, false);
      if (!failed.ok) assert.equal(failed.errorCode, 'pin_storage');
      assert.equal(mock.sessionData.has(SESSION_PIN_WRAP), true);
      assert.equal(mock.localData.has(LOCAL_PIN_WRAP), false);
      assert.equal((mock.localData.get(LOCAL_PIN_META) as { lockMode: string }).lockMode, 'session');
    });
  });

  it('rolls back session pinWrap and pinMeta and returns pin_storage when removing local pinWrap fails', async () => {
    const fx = await makeFixture();
    let failLocalPinRemove = false;
    const mock = createMockExt({
      onLocalRemove(keys) {
        const list = Array.isArray(keys) ? keys : [keys];
        if (failLocalPinRemove && list.includes(LOCAL_PIN_WRAP)) {
          throw new Error('QuotaExceededError');
        }
      },
    });
    const opfs = createMockOpfs();
    await withMockChromeOpfs(opfs.root, async () => {
      const ctrl = createBackgroundController(mock.api, makeFetch(fx), {
        repromptBackoffMs: [0, 0, 0],
      });
      await connectUnlocked(ctrl);

      // Start with persistent PIN (stored in storage.local)
      assert.equal(
        (await ctrl.handleMessage({
          type: 'setPin',
          masterPassword: TEST_PW,
          pin: TEST_PIN,
          lockOnRestart: false,
        })).ok,
        true,
      );
      const prevMeta = structuredClone(mock.localData.get(LOCAL_PIN_META));
      const prevLocalWrap = structuredClone(mock.localData.get(LOCAL_PIN_WRAP));
      assert.equal(mock.sessionData.has(SESSION_PIN_WRAP), false);

      failLocalPinRemove = true;
      const failed = await ctrl.handleMessage({
        type: 'setPin',
        masterPassword: TEST_PW,
        pin: TEST_PIN_2,
        lockOnRestart: true,
      });
      assert.equal(failed.ok, false);
      if (!failed.ok) assert.equal(failed.errorCode, 'pin_storage');
      assert.equal(mock.sessionData.has(SESSION_PIN_WRAP), false);
      assert.deepEqual(mock.localData.get(LOCAL_PIN_WRAP), prevLocalWrap);
      assert.deepEqual(mock.localData.get(LOCAL_PIN_META), prevMeta);
      assert.equal(failed.state?.pinLockOnRestart, false);
    });
  });

  it('signOut and resetLocal clear session/local pinWrap, pinMeta, and nk-pin-wipe', async () => {
    const fx = await makeFixture();
    for (const action of ['signOut', 'resetLocal'] as const) {
      const mock = createMockExt();
      const opfs = createMockOpfs();
      await withMockChromeOpfs(opfs.root, async () => {
        const ctrl = createBackgroundController(mock.api, makeFetch(fx));
        await connectUnlocked(ctrl);
        assert.equal(
          (await ctrl.handleMessage({
            type: 'setPin',
            masterPassword: TEST_PW,
            pin: TEST_PIN,
            lockOnRestart: false,
          })).ok,
          true,
        );
        opfs.files.set(
          OPFS_PIN_WIPE_FILE,
          JSON.stringify({ v: 1, accountBindHash: 'abc', wipedAt: 1, epoch: 1 }),
        );
        const res = await ctrl.handleMessage({ type: action });
        assert.equal(res.ok, true);
        assert.equal(mock.sessionData.has(SESSION_PIN_WRAP), false);
        assert.equal(mock.localData.has(LOCAL_PIN_WRAP), false);
        assert.equal(mock.localData.has(LOCAL_PIN_META), false);
        assert.equal(opfs.files.has(OPFS_PIN_WIPE_FILE), false);
      });
    }
  });
});

describe('PIN unlock flow, retry cap, fail-closed disk, rotation, and disabled block', () => {
  it('unlocks with PIN using saved stayDuration, schedules auto-lock, and does not grant reprompt allowance', async () => {
    const fx = await makeFixture();
    const mock = createMockExt();
    const opfs = createMockOpfs();
    await withMockChromeOpfs(opfs.root, async () => {
      const ctrl = createBackgroundController(mock.api, makeFetch(fx));
      await connectUnlocked(ctrl, '4h');
      assert.equal(
        (await ctrl.handleMessage({
          type: 'setPin',
          masterPassword: TEST_PW,
          pin: TEST_PIN,
          lockOnRestart: true,
        })).ok,
        true,
      );
      await ctrl.handleMessage({ type: 'lock' });
      assert.equal(mock.alarms.size, 0);

      const unlocked = await ctrl.handleMessage({ type: 'unlockWithPin', pin: TEST_PIN });
      assert.equal(unlocked.ok, true);
      assert.equal(unlocked.state?.screen, 'unlocked');
      assert.equal(unlocked.state?.stayDuration, '4h');
      assert.ok(unlocked.state?.lockAt !== null);
      assert.ok(mock.alarms.has('notchkey-autolock'));

      // Reprompt-protected item still refuses reveal without master password
      const rev = await ctrl.handleItemMessage({
        type: 'revealItemSecret',
        itemId: REPROMPT_ITEM_ID,
        target: { kind: 'password' },
      });
      assert.equal(rev.ok, false);
      if (!rev.ok) assert.equal(rev.reason, 'reprompt_required');
    });
  });

  it('decrements triesLeft (4,3,2,1), wipes wrap/meta + writes nk-pin-wipe on 5th wrong try, and refuses 6th', async () => {
    const fx = await makeFixture();
    const mock = createMockExt();
    const opfs = createMockOpfs();
    await withMockChromeOpfs(opfs.root, async () => {
      const ctrl = createBackgroundController(mock.api, makeFetch(fx));
      await connectUnlocked(ctrl);
      assert.equal(
        (await ctrl.handleMessage({
          type: 'setPin',
          masterPassword: TEST_PW,
          pin: TEST_PIN,
          lockOnRestart: false,
        })).ok,
        true,
      );
      await ctrl.handleMessage({ type: 'lock' });

      for (const expectedLeft of [4, 3, 2, 1]) {
        const res = await ctrl.handleMessage({ type: 'unlockWithPin', pin: '000000' });
        assert.equal(res.ok, false);
        if (!res.ok) {
          assert.equal(res.errorCode, 'pin_wrong');
          assert.equal(res.triesLeft, expectedLeft);
        }
        assert.equal(mock.localData.has(LOCAL_PIN_WRAP), true);
      }

      // 5th wrong try wipes everything and writes OPFS tombstone
      const fifth = await ctrl.handleMessage({ type: 'unlockWithPin', pin: '000000' });
      assert.equal(fifth.ok, false);
      if (!fifth.ok) assert.equal(fifth.errorCode, 'pin_wiped');
      assert.equal(fifth.state?.pinAvailable, false);
      assert.equal(fifth.state?.pinConfigured, false);
      assert.equal(mock.sessionData.has(SESSION_PIN_WRAP), false);
      assert.equal(mock.localData.has(LOCAL_PIN_WRAP), false);
      assert.equal(mock.localData.has(LOCAL_PIN_META), false);
      assert.equal(opfs.files.has(OPFS_PIN_WIPE_FILE), true);

      // 6th try (even with the old real PIN!) is refused
      const sixth = await ctrl.handleMessage({ type: 'unlockWithPin', pin: TEST_PIN });
      assert.equal(sixth.ok, false);
      if (!sixth.ok) assert.equal(sixth.errorCode, 'pin_wiped');
    });
  });

  it('fails closed with pin_storage when persisting failCount fails (full disk)', async () => {
    const fx = await makeFixture();
    let failPinWrite = false;
    const mock = createMockExt({
      onLocalSet(items) {
        if (failPinWrite && LOCAL_PIN_WRAP in items) {
          throw new Error('QuotaExceededError');
        }
      },
    });
    const opfs = createMockOpfs();
    await withMockChromeOpfs(opfs.root, async () => {
      const ctrl = createBackgroundController(mock.api, makeFetch(fx));
      await connectUnlocked(ctrl);
      assert.equal(
        (await ctrl.handleMessage({
          type: 'setPin',
          masterPassword: TEST_PW,
          pin: TEST_PIN,
          lockOnRestart: false,
        })).ok,
        true,
      );
      await ctrl.handleMessage({ type: 'lock' });

      failPinWrite = true;
      const res = await ctrl.handleMessage({ type: 'unlockWithPin', pin: TEST_PIN });
      assert.equal(res.ok, false);
      if (!res.ok) assert.equal(res.errorCode, 'pin_storage');
      assert.equal(res.state?.screen, 'locked');
    });
  });

  it('rejects and wipes stale wrap on account key rotation and blocks PIN when disabled', async () => {
    // Key rotation (wrappedUserKey changed)
    {
      const fx = await makeFixture();
      const mock = createMockExt();
      const opfs = createMockOpfs();
      await withMockChromeOpfs(opfs.root, async () => {
        const ctrl = createBackgroundController(mock.api, makeFetch(fx));
        await connectUnlocked(ctrl);
        assert.equal(
          (await ctrl.handleMessage({
            type: 'setPin',
            masterPassword: TEST_PW,
            pin: TEST_PIN,
            lockOnRestart: false,
          })).ok,
          true,
        );
        await ctrl.handleMessage({ type: 'lock' });

        const acct = mock.localData.get(LOCAL_ACCOUNT) as StoredAccount;
        mock.localData.set(LOCAL_ACCOUNT, {
          ...acct,
          wrappedUserKey: '2.rotatedkey==|rotatedcipher==|rotatedmac==',
        });

        const res = await ctrl.handleMessage({ type: 'unlockWithPin', pin: TEST_PIN });
        assert.equal(res.ok, false);
        if (!res.ok) assert.equal(res.errorCode, 'pin_unavailable');
        assert.equal(mock.localData.has(LOCAL_PIN_WRAP), false);
        assert.equal(mock.localData.has(LOCAL_PIN_META), false);
      });
    }

    // Disabled lock reason blocks PIN unlock
    {
      const fx = await makeFixture();
      const mock = createMockExt();
      const opfs = createMockOpfs();
      await withMockChromeOpfs(opfs.root, async () => {
        const ctrl = createBackgroundController(mock.api, makeFetch(fx));
        await connectUnlocked(ctrl);
        assert.equal(
          (await ctrl.handleMessage({
            type: 'setPin',
            masterPassword: TEST_PW,
            pin: TEST_PIN,
            lockOnRestart: true,
          })).ok,
          true,
        );
        await ctrl.handleMessage({ type: 'lock' });
        mock.localData.set(LOCAL_LOCK_REASON, { kind: 'disabled', at: Date.now() });

        const st = await ctrl.handleMessage({ type: 'getState' });
        assert.equal(st.state?.pinAvailable, false);
        const res = await ctrl.handleMessage({ type: 'unlockWithPin', pin: TEST_PIN });
        assert.equal(res.ok, false);
        if (!res.ok) assert.equal(res.errorCode, 'pin_unavailable');
        assert.equal(res.state?.screen, 'locked');
      });
    }
  });
});
