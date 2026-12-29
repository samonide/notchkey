import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createBackgroundController } from '../src/background/controller.js';
import { clearLocalFallback } from '../src/popup/reset-fallback.js';
import { deriveMasterKey, stretchMasterKey, hashMasterPassword } from '../src/crypto/kdf.js';
import { encryptV1 } from '../src/crypto/enc-v1.js';
import { utf8ToBytes } from '../src/crypto/bytes.js';
import {
  LOCAL_ACCOUNT,
  LOCAL_EPOCH,
  LOCAL_PREFS,
  LOCAL_SIGNING_OUT,
  LOCAL_SYNC_CACHE,
} from '../src/platform/storage-keys.js';

const LOCAL_STORAGE_GEN = 'storageGen';
const SESSION_UNSAVED = 'unsaved';
import type { WebExtApi } from '../src/platform/ext.js';
import type { KdfParams, StoredAccount, StoredSyncCache } from '../src/types/vault.js';

const TEST_KDF: KdfParams = { kdf: 0, iterations: 600000 };
const TEST_URL = 'https://vault.example.test';
const TEST_EMAIL = 'user@example.test';
const TEST_PW = 'CorrectHorseBattery-2026!';
const SECRET_ITEM_NAME = 'UniqueTopSecretBankItem';
const SECRET_REFRESH = 'rt-super-secret-token-value';

interface OpfsHooks {
  onRemove?: (name: string) => void | Promise<void> | 'ignored';
  onWrite?: (name: string, data: string) => void | Promise<void>;
  onCreateWritable?: (name: string) => void | Promise<void>;
  onMove?: (from: string, to: string) => void | Promise<void>;
  onRead?: (name: string) => void | Promise<void>;
  onGetFileHandle?: (name: string) => void | Promise<void>;
}

function createMockOpfs(hooks: OpfsHooks = {}) {
  const files = new Map<string, string>();

  function notFound(name: string): Error {
    const err = new Error(`File not found: ${name}`);
    err.name = 'NotFoundError';
    return err;
  }

  function makeHandle(name: string): FileSystemFileHandle {
    let curName = name;
    const handle = {
      kind: 'file' as const,
      get name() {
        return curName;
      },
      async getFile() {
        await hooks.onRead?.(curName);
        if (!files.has(curName)) throw notFound(curName);
        const content = files.get(curName)!;
        return new File([content], curName);
      },
      async createWritable() {
        await hooks.onCreateWritable?.(curName);
        let buf = '';
        return {
          async write(chunk: unknown) {
            buf += typeof chunk === 'string' ? chunk : String(chunk);
          },
          async close() {
            await hooks.onWrite?.(curName, buf);
            files.set(curName, buf);
          },
          async abort() {},
        } as unknown as FileSystemWritableFileStream;
      },
      async move(newName: string) {
        await hooks.onMove?.(curName, newName);
        if (!files.has(curName)) throw notFound(curName);
        files.set(newName, files.get(curName)!);
        files.delete(curName);
        curName = newName;
      },
      async isSameEntry(other: FileSystemHandle) {
        return other.name === curName;
      },
    };
    return handle as unknown as FileSystemFileHandle;
  }

  const root = {
    kind: 'directory' as const,
    name: '',
    async getFileHandle(name: string, opts?: { create?: boolean }) {
      await hooks.onGetFileHandle?.(name);
      if (!files.has(name)) {
        if (opts?.create) {
          files.set(name, '');
        } else {
          throw notFound(name);
        }
      }
      return makeHandle(name);
    },
    async removeEntry(name: string) {
      const r = await hooks.onRemove?.(name);
      if (r === 'ignored') return;
      if (!files.has(name)) throw notFound(name);
      files.delete(name);
    },
    entries() {
      return files.keys();
    },
    async *keys() {
      yield* [...files.keys()];
    },
  } as unknown as FileSystemDirectoryHandle;

  return { files, root };
}

function withMockNavigatorGetDirectory<T>(
  getDirectory: () => Promise<FileSystemDirectoryHandle>,
  fn: () => Promise<T>,
): Promise<T> {
  const prev = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  Object.defineProperty(globalThis, 'navigator', {
    configurable: true,
    value: { storage: { getDirectory } },
  });
  return fn().finally(() => {
    if (prev) Object.defineProperty(globalThis, 'navigator', prev);
    else delete (globalThis as Record<string, unknown>).navigator;
  });
}

function withMockNavigatorOpfs<T>(root: FileSystemDirectoryHandle | null, fn: () => Promise<T>): Promise<T> {
  const prev = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  Object.defineProperty(globalThis, 'navigator', {
    configurable: true,
    value: root ? { storage: { getDirectory: async () => root } } : {},
  });
  return fn().finally(() => {
    if (prev) Object.defineProperty(globalThis, 'navigator', prev);
    else delete (globalThis as Record<string, unknown>).navigator;
  });
}

interface LocalHooks {
  onLocalSet?: (items: Record<string, unknown>) => Promise<void> | void;
  onLocalGet?: (keys: string | string[] | null | undefined) => Promise<void> | void;
  onLocalRemove?: (keys: string | string[]) => Promise<void> | void | 'ignored';
  onLocalClear?: () => Promise<void> | void | 'ignored';
  onSessionGet?: (keys: string | string[] | null | undefined) => Promise<void> | void;
  onSessionSet?: (items: Record<string, unknown>) => Promise<void> | void;
  onSessionRemove?: (keys: string | string[]) => Promise<void> | void;
  onSessionClear?: () => Promise<void> | void;
}

function createMockExt(opts: { origin?: 'chrome' | 'firefox'; hooks?: LocalHooks } = {}) {
  const origin = opts.origin ?? 'chrome';
  const hooks = opts.hooks ?? {};
  const localData = new Map<string, unknown>();
  const sessionData = new Map<string, unknown>();
  const calls = { clear: 0, remove: 0, set: 0 };

  const api: WebExtApi = {
    storage: {
      local: {
        async get(keys?: string | string[] | null) {
          await hooks.onLocalGet?.(keys);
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
          calls.set++;
          await hooks.onLocalSet?.(items);
          for (const [k, v] of Object.entries(items)) localData.set(k, structuredClone(v));
        },
        async remove(keys: string | string[]) {
          calls.remove++;
          const r = await hooks.onLocalRemove?.(keys);
          if (r === 'ignored') return;
          for (const k of Array.isArray(keys) ? keys : [keys]) localData.delete(k);
        },
        async clear() {
          calls.clear++;
          const r = await hooks.onLocalClear?.();
          if (r === 'ignored') return;
          localData.clear();
        },
      },
      session: {
        async get(keys?: string | string[] | null) {
          await hooks.onSessionGet?.(keys);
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
          await hooks.onSessionRemove?.(keys);
          for (const k of Array.isArray(keys) ? keys : [keys]) sessionData.delete(k);
        },
        async clear() {
          await hooks.onSessionClear?.();
          sessionData.clear();
        },
      },
    },
    alarms: {
      create() {},
      async clear() { return true; },
      onAlarm: { addListener() {} },
    },
    permissions: {
      async contains() { return true; },
      async request() { return true; },
    },
    runtime: {
      async sendMessage() { return undefined as never; },
      getURL(p: string) {
        return `${origin === 'chrome' ? 'chrome-extension' : 'moz-extension'}://testid/${p}`;
      },
      onMessage: { addListener() {} },
    },
  };

  return { api, localData, sessionData, calls, hooks };
}

async function makeFixture(email: string = TEST_EMAIL) {
  const mk = await deriveMasterKey(TEST_PW, email, TEST_KDF);
  const stretched = await stretchMasterKey(mk);
  const passwordHash = await hashMasterPassword(mk, TEST_PW);
  const rawUserKey = crypto.getRandomValues(new Uint8Array(64));
  const wrappedUserKey = await encryptV1(rawUserKey, stretched);
  const encName = await encryptV1(utf8ToBytes(SECRET_ITEM_NAME), rawUserKey);
  const encUser = await encryptV1(utf8ToBytes('acct@example.test'), rawUserKey);
  const encPass = await encryptV1(utf8ToBytes('item-pw-123'), rawUserKey);
  return {
    wrappedUserKey,
    passwordHash,
    rawUserKey,
    ciphers: [
      { id: 'c1', type: 1, name: encName, login: { username: encUser, password: encPass, uris: [] } },
    ],
  };
}

function makeFetch(fx: Awaited<ReturnType<typeof makeFixture>>, getOffline: () => boolean = () => false): typeof fetch {
  const jsonHeaders = { 'content-type': 'application/json' };
  return async (input) => {
    if (getOffline()) throw new TypeError('Network unreachable');
    const url = String(input);
    if (url.endsWith('/prelogin/password') || url.endsWith('/identity/accounts/prelogin')) {
      return new Response(JSON.stringify({ kdf: TEST_KDF.kdf, kdfIterations: TEST_KDF.iterations }), {
        status: 200,
        headers: jsonHeaders,
      });
    }
    if (url.endsWith('/identity/connect/token')) {
      return new Response(
        JSON.stringify({
          access_token: 'at-1',
          refresh_token: SECRET_REFRESH,
          Key: fx.wrappedUserKey,
          Kdf: TEST_KDF.kdf,
          KdfIterations: TEST_KDF.iterations,
        }),
        { status: 200, headers: jsonHeaders },
      );
    }
    if (url.endsWith('/api/sync')) {
      return new Response(JSON.stringify({ profile: { key: fx.wrappedUserKey }, ciphers: fx.ciphers }), {
        status: 200,
        headers: jsonHeaders,
      });
    }
    return new Response('not found', { status: 404 });
  };
}

function makeEnvelope(data: Record<string, unknown>, overrides: Partial<{ v: number; gen: number; epoch: number; deviceId: string | null }> = {}) {
  const acct = data[LOCAL_ACCOUNT] as StoredAccount | undefined;
  return JSON.stringify({
    v: overrides.v ?? 1,
    gen: overrides.gen ?? (typeof data[LOCAL_STORAGE_GEN] === 'number' ? data[LOCAL_STORAGE_GEN] : 1),
    epoch: overrides.epoch ?? (typeof data[LOCAL_EPOCH] === 'number' ? data[LOCAL_EPOCH] : 1),
    deviceId: overrides.deviceId !== undefined ? overrides.deviceId : (acct?.deviceId ?? null),
    data,
  });
}

describe('Chrome post-ENOSPC storage recovery', () => {
  it('Part A: signOut and switchAccount always call storage.local.clear() on Chrome and Firefox', async () => {
    const fx = await makeFixture();
    for (const origin of ['chrome', 'firefox'] as const) {
      const opfs = createMockOpfs();
      const mock = createMockExt({ origin });
      await withMockNavigatorOpfs(origin === 'chrome' ? opfs.root : null, async () => {
        const ctrl = createBackgroundController(mock.api, makeFetch(fx));
        const conn = await ctrl.handleMessage({
          type: 'connect',
          serverUrl: TEST_URL,
          email: TEST_EMAIL,
          masterPassword: TEST_PW,
          stayDuration: '4h',
        });
        assert.equal(conn.ok, true);
        mock.calls.clear = 0;
        const so = await ctrl.handleMessage({ type: 'signOut' });
        assert.equal(so.ok, true);
        assert.equal(so.state?.screen, 'setup');
        assert.equal(mock.calls.clear, 1, `${origin}: signOut must call storage.local.clear() even when healthy`);
      });
    }
  });

  it('signOut marks unfinished when OPFS backup deletion fails, keeping unlock blocked', async () => {
    const fx = await makeFixture();
    const opfs = createMockOpfs({
      onRemove: (name) => {
        if (name === 'nk-backup.json') return 'ignored';
      },
    });
    const mock = createMockExt({ origin: 'chrome' });
    await withMockNavigatorOpfs(opfs.root, async () => {
      const ctrl = createBackgroundController(mock.api, makeFetch(fx));
      const conn = await ctrl.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
      assert.equal(conn.ok, true);
      opfs.files.set('nk-backup.json', makeEnvelope(Object.fromEntries(mock.localData)));
      const so = await ctrl.handleMessage({ type: 'signOut' });
      assert.equal(so.ok, false, 'signOut must fail if OPFS backup cannot be removed');
      assert.equal(Boolean(so.state?.signOutNote), true, 'unfinished sign-out must show signOutNote');
      assert.equal(mock.localData.get(LOCAL_SIGNING_OUT), true);
    });
  });

  it('resetLocal fails and marks unfinished when OPFS backup deletion fails', async () => {
    const fx = await makeFixture();
    const opfs = createMockOpfs({
      onRemove: (name) => {
        if (name === 'nk-backup.json') throw new Error('disk busy');
      },
    });
    const mock = createMockExt({ origin: 'chrome' });
    await withMockNavigatorOpfs(opfs.root, async () => {
      const ctrl = createBackgroundController(mock.api, makeFetch(fx));
      await ctrl.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
      opfs.files.set('nk-backup.json', makeEnvelope(Object.fromEntries(mock.localData)));
      const res = await ctrl.handleMessage({ type: 'resetLocal' });
      assert.equal(res.ok, false, 'resetLocal must fail if OPFS backup remains');
      assert.equal(mock.localData.get(LOCAL_SIGNING_OUT), true);
    });
  });

  it('reset-fallback clears OPFS files too and throws if backup remains', async () => {
    const opfs = createMockOpfs();
    const mock = createMockExt({ origin: 'chrome' });
    opfs.files.set('nk-clean', '1');
    opfs.files.set('nk-gen', '5');
    opfs.files.set('nk-backup.json', '{"v":1}');
    opfs.files.set('nk-backup.tmp', 'partial');
    mock.localData.set(LOCAL_ACCOUNT, { email: TEST_EMAIL });

    await withMockNavigatorOpfs(opfs.root, async () => {
      await clearLocalFallback(mock.api);
      assert.equal(opfs.files.size, 0, 'clearLocalFallback must delete all OPFS files');
    });

    const stubborn = createMockOpfs({
      onRemove: (name) => {
        if (name === 'nk-backup.json') return 'ignored';
      },
    });
    stubborn.files.set('nk-backup.json', '{"v":1}');
    await withMockNavigatorOpfs(stubborn.root, async () => {
      await assert.rejects(() => clearLocalFallback(mock.api), /present|clear/i);
    });
  });

  it('heal writes encrypted backup (no plaintext secrets), clears, restores, verifies full content, and writes new state after heal', async () => {
    const fx = await makeFixture();
    const opfsSamples: string[] = [];
    const opfs = createMockOpfs({
      onWrite: (_name, data) => { opfsSamples.push(data); },
    });
    const mock = createMockExt({ origin: 'chrome' });
    await withMockNavigatorOpfs(opfs.root, async () => {
      const ctrl = createBackgroundController(mock.api, makeFetch(fx));
      await ctrl.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
      await ctrl.handleMessage({ type: 'sync' });
      // Simulate ENOSPC during a theme write -> marks damaged (removes nk-clean)
      mock.hooks.onLocalSet = () => { throw new Error('FILE_ERROR_NO_SPACE'); };
      const failed = await ctrl.handleMessage({ type: 'setTheme', theme: 'dark' });
      assert.equal(failed.ok, false);
      assert.equal(opfs.files.has('nk-clean'), false, 'nk-clean must be removed after write error');

      // Space freed and browser restarted; next write heals first (clear + restore), THEN writes new theme
      mock.hooks.onLocalSet = undefined;
      const ctrl2 = createBackgroundController(mock.api, makeFetch(fx));
      const events: string[] = [];
      mock.hooks.onLocalClear = () => { events.push('clear'); };
      mock.hooks.onLocalSet = (items) => {
        if (LOCAL_PREFS in items) events.push(`prefs:${(items[LOCAL_PREFS] as { theme: string | null }).theme}`);
      };
      const healed = await ctrl2.handleMessage({ type: 'setTheme', theme: 'dark' });
      assert.equal(healed.ok, true);
      assert.equal(events[0], 'clear', 'clear must happen before new state write');
      assert.equal(events[events.length - 1], 'prefs:dark', 'new theme must be written after heal');
      assert.equal(opfs.files.has('nk-backup.json'), false, 'backup must be removed after heal');
      assert.equal(opfs.files.has('nk-clean'), true, 'nk-clean must be recreated after heal');

      // No plaintext secrets in any OPFS file written during the whole run
      for (const sample of opfsSamples) {
        assert.equal(sample.includes(SECRET_ITEM_NAME), false, 'plaintext item name must never appear in OPFS');
        assert.equal(sample.includes(SECRET_REFRESH), false, 'plaintext refresh token must never appear in OPFS');
        assert.equal(sample.includes(TEST_PW), false, 'master password must never appear in OPFS');
      }
    });
  });

  it('heal fails safely if backup cannot be deleted after restore', async () => {
    const fx = await makeFixture();
    const opfs = createMockOpfs({
      onRemove: (name) => {
        if (name === 'nk-backup.json') return 'ignored';
      },
    });
    const mock = createMockExt({ origin: 'chrome' });
    await withMockNavigatorOpfs(opfs.root, async () => {
      const ctrl = createBackgroundController(mock.api, makeFetch(fx));
      await ctrl.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
      mock.hooks.onLocalSet = () => { throw new Error('FILE_ERROR_NO_SPACE'); };
      await ctrl.handleMessage({ type: 'setTheme', theme: 'dark' });
      mock.hooks.onLocalSet = undefined;
      const ctrl2 = createBackgroundController(mock.api, makeFetch(fx));
      const res = await ctrl2.handleMessage({ type: 'setTheme', theme: 'dark' });
      assert.equal(res.ok, false, 'heal must fail if nk-backup.json could not be deleted');
      assert.equal(opfs.files.has('nk-backup.json'), true);
    });
  });

  it('full-content per-key verification detects altered content even with matching keys and counts', async () => {
    const fx = await makeFixture();
    const opfs = createMockOpfs();
    const mock = createMockExt({ origin: 'chrome' });
    await withMockNavigatorOpfs(opfs.root, async () => {
      const ctrl = createBackgroundController(mock.api, makeFetch(fx));
      await ctrl.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
      mock.hooks.onLocalSet = () => { throw new Error('FILE_ERROR_NO_SPACE'); };
      await ctrl.handleMessage({ type: 'setTheme', theme: 'dark' });
      const ctrl2 = createBackgroundController(mock.api, makeFetch(fx));
      // Corrupt one value during restore write (same keys and length!)
      mock.hooks.onLocalSet = (items) => {
        if (LOCAL_ACCOUNT in items) {
          const a = structuredClone(items[LOCAL_ACCOUNT] as StoredAccount);
          a.email = 'tampr@example.test';
          mock.localData.set(LOCAL_ACCOUNT, a);
          for (const [k, v] of Object.entries(items)) {
            if (k !== LOCAL_ACCOUNT) mock.localData.set(k, structuredClone(v));
          }
          // Skip default set inside mock by throwing? No, mutate items directly.
          (items[LOCAL_ACCOUNT] as StoredAccount).email = 'tampr@example.test';
        }
      };
      const res = await ctrl2.handleMessage({ type: 'setTheme', theme: 'dark' });
      assert.equal(res.ok, false, 'restore verification must fail on altered value content');
      assert.equal(opfs.files.has('nk-backup.json'), true, 'keep backup when verify fails');
    });
  });

  it('stale backup (older gen or different deviceId) is ignored and deleted on startup', async () => {
    const fx = await makeFixture();
    const opfs = createMockOpfs();
    const mock = createMockExt({ origin: 'chrome' });
    await withMockNavigatorOpfs(opfs.root, async () => {
      const ctrl1 = createBackgroundController(mock.api, makeFetch(fx));
      await ctrl1.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
      await ctrl1.handleMessage({ type: 'setTheme', theme: 'light' });
      const snap = Object.fromEntries(mock.localData);
      const olderAcct = { ...(snap[LOCAL_ACCOUNT] as StoredAccount), email: TEST_EMAIL, deviceId: 'old-device' };
      const olderData = { ...snap, [LOCAL_ACCOUNT]: olderAcct, [LOCAL_STORAGE_GEN]: 1, [LOCAL_EPOCH]: 1 };
      mock.localData.set(LOCAL_STORAGE_GEN, 10);
      opfs.files.set('nk-backup.json', makeEnvelope(olderData, { gen: 1, epoch: 1, deviceId: 'old-device' }));

      mock.sessionData.clear();
      const ctrl2 = createBackgroundController(mock.api, makeFetch(fx));
      const st = await ctrl2.handleMessage({ type: 'getState' });
      assert.equal(st.state?.email, TEST_EMAIL, 'newer account must not be overwritten by older backup');
      assert.equal(opfs.files.has('nk-backup.json'), false, 'stale backup must be deleted');
    });
  });

  it('failed restore due to lack of space throws (recovery screen, never setup) and keeps backup', async () => {
    const fx = await makeFixture();
    const opfs = createMockOpfs();
    const mock = createMockExt({ origin: 'chrome' });
    await withMockNavigatorOpfs(opfs.root, async () => {
      const ctrl1 = createBackgroundController(mock.api, makeFetch(fx));
      await ctrl1.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
      const snap = Object.fromEntries(mock.localData);
      opfs.files.set('nk-backup.json', makeEnvelope(snap, { gen: 5, epoch: 5 }));
      mock.localData.clear(); // killed right after clear()
      mock.sessionData.clear();
      mock.hooks.onLocalSet = () => { throw new Error('FILE_ERROR_NO_SPACE'); };

      const ctrl2 = createBackgroundController(mock.api, makeFetch(fx));
      await assert.rejects(() => ctrl2.handleMessage({ type: 'getState' }));
      assert.equal(opfs.files.has('nk-backup.json'), true, 'backup must stay when restore fails');

      // Free space and retry: restores cleanly!
      mock.hooks.onLocalSet = undefined;
      const retried = await ctrl2.handleMessage({ type: 'getState' });
      assert.equal(retried.state?.screen, 'locked');
      assert.equal(retried.state?.email, TEST_EMAIL);
      assert.equal(opfs.files.has('nk-backup.json'), false);
    });
  });

  it('broken/truncated backup is dropped only when storage has a complete account, else throws', async () => {
    const fx = await makeFixture();
    const opfs = createMockOpfs();
    const mock = createMockExt({ origin: 'chrome' });
    await withMockNavigatorOpfs(opfs.root, async () => {
      // Case A: empty storage + truncated backup -> must throw (never setup!)
      opfs.files.set('nk-backup.json', '{"v":1,"gen":5,"data":{"account":{"ema');
      const ctrl1 = createBackgroundController(mock.api, makeFetch(fx));
      await assert.rejects(() => ctrl1.handleMessage({ type: 'getState' }));
      assert.equal(opfs.files.has('nk-backup.json'), true);

      // Case B: complete account in storage + truncated backup -> drop backup and continue
      const seedOpfs = createMockOpfs();
      const seedMock = createMockExt({ origin: 'chrome' });
      await withMockNavigatorOpfs(seedOpfs.root, async () => {
        const seedCtrl = createBackgroundController(seedMock.api, makeFetch(fx));
        await seedCtrl.handleMessage({
          type: 'connect',
          serverUrl: TEST_URL,
          email: TEST_EMAIL,
          masterPassword: TEST_PW,
          stayDuration: '4h',
        });
      });
      for (const [k, v] of seedMock.localData) mock.localData.set(k, v);
      const ctrl2 = createBackgroundController(mock.api, makeFetch(fx));
      const st = await ctrl2.handleMessage({ type: 'getState' });
      assert.equal(st.state?.email, TEST_EMAIL);
      assert.equal(opfs.files.has('nk-backup.json'), false, 'broken backup dropped when complete account exists');
    });
  });

  it('pending backup check runs once per background start, not on every read', async () => {
    const fx = await makeFixture();
    let backupChecks = 0;
    const opfs = createMockOpfs({
      onGetFileHandle: (name) => {
        if (name === 'nk-backup.json') backupChecks++;
      },
    });
    const mock = createMockExt({ origin: 'chrome' });
    await withMockNavigatorOpfs(opfs.root, async () => {
      const ctrl = createBackgroundController(mock.api, makeFetch(fx));
      await ctrl.handleMessage({ type: 'getState' });
      const afterFirst = backupChecks;
      await ctrl.handleMessage({ type: 'getState' });
      await ctrl.handleMessage({ type: 'getState' });
      await ctrl.handleMessage({ type: 'getState' });
      assert.equal(backupChecks, afterFirst, 'must not re-check nk-backup.json on subsequent reads');
    });
  });

  it('kill after restore before deleting backup, and kill before recreating nk-clean', async () => {
    const fx = await makeFixture();
    const opfs = createMockOpfs();
    const mock = createMockExt({ origin: 'chrome' });
    await withMockNavigatorOpfs(opfs.root, async () => {
      const ctrl1 = createBackgroundController(mock.api, makeFetch(fx));
      await ctrl1.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
      const snap = Object.fromEntries(mock.localData);
      // Killed after restore completed, before nk-backup.json was deleted
      opfs.files.set('nk-backup.json', makeEnvelope(snap));
      opfs.files.delete('nk-clean');
      mock.sessionData.clear();
      mock.calls.clear = 0;
      const ctrl2 = createBackgroundController(mock.api, makeFetch(fx));
      const st = await ctrl2.handleMessage({ type: 'getState' });
      assert.equal(st.state?.email, TEST_EMAIL);
      assert.equal(mock.calls.clear, 0, 'already-matching restore should delete backup without redundant clear');
      assert.equal(opfs.files.has('nk-backup.json'), false);
      assert.equal(opfs.files.has('nk-clean'), true);

      // Killed after backup delete, before nk-clean was recreated
      opfs.files.delete('nk-clean');
      mock.sessionData.clear();
      const ctrl3 = createBackgroundController(mock.api, makeFetch(fx));
      await ctrl3.handleMessage({ type: 'getState' });
      const res = await ctrl3.handleMessage({ type: 'setTheme', theme: 'dark' });
      assert.equal(res.ok, true);
      assert.equal(mock.calls.clear, 1, 'missing nk-clean must trigger heal on next write');
      assert.equal(opfs.files.has('nk-clean'), true);
    });
  });

  it('Firefox keeps its existing path (never touches OPFS) except clear() on sign out', async () => {
    const fx = await makeFixture();
    let opfsTouched = false;
    const opfs = createMockOpfs({
      onGetFileHandle: () => { opfsTouched = true; },
      onWrite: () => { opfsTouched = true; },
      onRemove: () => { opfsTouched = true; },
    });
    const mock = createMockExt({ origin: 'firefox' });
    await withMockNavigatorOpfs(opfs.root, async () => {
      const ctrl = createBackgroundController(mock.api, makeFetch(fx));
      await ctrl.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
      await ctrl.handleMessage({ type: 'setTheme', theme: 'dark' });
      await ctrl.handleMessage({ type: 'lock' });
      assert.equal(opfsTouched, false, 'Firefox must never touch OPFS');
      assert.equal(mock.localData.has(LOCAL_STORAGE_GEN), false, 'Firefox must not add storageGen key');
    });
  });

  it('lock and signOut clear session key before waiting behind a running heal', { timeout: 10000 }, async () => {
    const fx = await makeFixture();
    let resolveBackup!: () => void;
    let backupStarted!: () => void;
    const startedP = new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('nk-backup.tmp write never started')), 2000);
      backupStarted = () => {
        clearTimeout(timer);
        resolve();
      };
    });
    const releaseP = new Promise<void>((r) => { resolveBackup = r; });

    const opfs = createMockOpfs({
      onWrite: async (name) => {
        if (name === 'nk-backup.tmp') {
          backupStarted();
          await releaseP;
        }
      },
    });
    const mock = createMockExt({ origin: 'chrome' });
    await withMockNavigatorOpfs(opfs.root, async () => {
      const ctrl = createBackgroundController(mock.api, makeFetch(fx));
      await ctrl.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
      mock.hooks.onLocalSet = () => { throw new Error('FILE_ERROR_NO_SPACE'); };
      await ctrl.handleMessage({ type: 'setTheme', theme: 'dark' });
      mock.hooks.onLocalSet = undefined;
      const ctrl2 = createBackgroundController(mock.api, makeFetch(fx));
      const healingWrite = ctrl2.handleMessage({ type: 'setTheme', theme: 'dark' });
      try {
        await startedP;
        assert.equal(mock.sessionData.has('userKeyB64'), true);

        const lockPromise = ctrl2.handleMessage({ type: 'lock' });
        await new Promise((r) => setTimeout(r, 20));
        assert.equal(mock.sessionData.has('userKeyB64'), false, 'lock must clear session key before heal finishes');

        resolveBackup();
        await healingWrite;
        const locked = await lockPromise;
        assert.equal(locked.state?.screen, 'locked');
      } finally {
        resolveBackup();
      }
    });
  });

  it('upgrade from 91085c9 healthy storage works without unnecessary clear()', async () => {
    const fx = await makeFixture();
    const opfs = createMockOpfs();
    const mock = createMockExt({ origin: 'chrome' });
    const acct: StoredAccount = {
      serverUrl: TEST_URL,
      email: TEST_EMAIL,
      kdf: TEST_KDF,
      wrappedUserKey: fx.wrappedUserKey,
      deviceId: 'legacy-dev',
      encryptedRefreshToken: null,
    };
    const sync: StoredSyncCache = { syncedAt: 123, ciphers: fx.ciphers };
    mock.localData.set(LOCAL_ACCOUNT, acct);
    mock.localData.set(LOCAL_SYNC_CACHE, sync);
    mock.localData.set(LOCAL_PREFS, { stayDuration: '4h', theme: 'light' });
    mock.localData.set(LOCAL_EPOCH, 3);
    // No LOCAL_STORAGE_GEN and no OPFS files (exact 91085c9 state)

    await withMockNavigatorOpfs(opfs.root, async () => {
      const ctrl = createBackgroundController(mock.api, makeFetch(fx));
      const st = await ctrl.handleMessage({ type: 'getState' });
      assert.equal(st.state?.email, TEST_EMAIL);
      assert.equal(mock.calls.clear, 0, 'healthy upgrade must not clear storage');
      assert.equal(opfs.files.has('nk-clean'), true, 'healthy upgrade initializes nk-clean');
    });
  });

  it('unfinished sign-out on damaged storage stays blocked after restart', async () => {
    const fx = await makeFixture();
    const opfs = createMockOpfs();
    const mock = createMockExt({ origin: 'chrome' });
    await withMockNavigatorOpfs(opfs.root, async () => {
      const ctrl1 = createBackgroundController(mock.api, makeFetch(fx));
      await ctrl1.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
      mock.hooks.onLocalClear = () => 'ignored';
      const so = await ctrl1.handleMessage({ type: 'signOut' });
      assert.equal(so.ok, false);
      assert.equal(mock.localData.get(LOCAL_SIGNING_OUT), true);

      // Simulate restart while disk is still refusing clears: must stay blocked, never reopen!
      mock.sessionData.clear();
      const ctrl2 = createBackgroundController(mock.api, makeFetch(fx));
      const st = await ctrl2.handleMessage({ type: 'getState' });
      assert.equal(Boolean(st.state?.signOutNote), true);
      const un = await ctrl2.handleMessage({ type: 'unlock', masterPassword: TEST_PW, stayDuration: '4h' });
      assert.equal(un.ok, false);
      assert.equal(mock.sessionData.has('userKeyB64'), false);
    });
  });

  it('disk full during heal leaves storage.local untouched and reports SaveError without looping', async () => {
    const fx = await makeFixture();
    const opfs = createMockOpfs({
      onWrite: async (name) => {
        if (name === 'nk-backup.tmp') throw new Error('QuotaExceededError');
      },
    });
    const mock = createMockExt({ origin: 'chrome' });
    await withMockNavigatorOpfs(opfs.root, async () => {
      const ctrl = createBackgroundController(mock.api, makeFetch(fx));
      await ctrl.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
      mock.hooks.onLocalSet = () => { throw new Error('FILE_ERROR_NO_SPACE'); };
      await ctrl.handleMessage({ type: 'setTheme', theme: 'dark' });
      mock.hooks.onLocalSet = undefined;
      mock.calls.clear = 0;

      const res = await ctrl.handleMessage({ type: 'setTheme', theme: 'dark' });
      assert.equal(res.ok, false);
      assert.equal(mock.calls.clear, 0, 'must never clear storage.local when backup write fails');
      assert.equal(mock.localData.has(LOCAL_ACCOUNT), true);
      assert.equal(opfs.files.has('nk-backup.tmp'), false, 'partial tmp file must be cleaned up');
    });
  });

  it('healNow times out when createWritable hangs after restart and skips OPFS for the session', { timeout: 10000 }, async () => {
    const fx = await makeFixture();
    let createWritableCalls = 0;
    const opfs = createMockOpfs({
      onCreateWritable: async () => {
        createWritableCalls++;
        if (createWritableCalls >= 1) {
          await new Promise<void>(() => {});
        }
      },
    });
    const mock = createMockExt({ origin: 'chrome' });
    // Seed a damaged account (nk-clean missing, storageGen > 0) as if Chrome restarted at 0 bytes free.
    await withMockNavigatorOpfs(createMockOpfs().root, async () => {
      const seed = createBackgroundController(mock.api, makeFetch(fx));
      await seed.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
    });
    mock.sessionData.clear();
    mock.calls.clear = 0;
    createWritableCalls = 0;

    await withMockNavigatorOpfs(opfs.root, async () => {
      const ctrl = createBackgroundController(mock.api, makeFetch(fx));
      const race = await Promise.race([
        ctrl.handleMessage({ type: 'setTheme', theme: 'dark' }),
        new Promise<{ timeout: true }>((r) => setTimeout(() => r({ timeout: true }), 4000)),
      ]);
      assert.equal('timeout' in race, false, 'hung createWritable inside healNow must time out');
      assert.equal((race as { ok: boolean }).ok, false, 'timed-out heal must report SaveError');
      assert.equal(mock.calls.clear, 0, 'timed-out heal must never clear storage.local');
      assert.equal(mock.localData.has(LOCAL_ACCOUNT), true);

      const callsAfterTimeout = createWritableCalls;
      // Subsequent queue operations must return immediately and skip OPFS createWritable.
      const st = await ctrl.handleMessage({ type: 'getState' });
      assert.equal(st.state?.email, TEST_EMAIL);
      const lk = await ctrl.handleMessage({ type: 'lock' });
      assert.equal(lk.state?.screen, 'locked');
      const un = await ctrl.handleMessage({ type: 'unlock', masterPassword: TEST_PW, stayDuration: '4h' });
      assert.equal(un.ok, true);
      const so = await ctrl.handleMessage({ type: 'signOut' });
      assert.equal(mock.localData.has(LOCAL_ACCOUNT), false, 'signOut must still clear storage');
      assert.equal(Boolean(so.state?.signOutNote), true, 'signOut must note OPFS could not be cleared');
      assert.equal(createWritableCalls, callsAfterTimeout, 'must skip OPFS createWritable for rest of session');
    });
  });

  it('recordGen hanging inside queue times out without blocking follow-up reads or locks', { timeout: 10000 }, async () => {
    const fx = await makeFixture();
    let blockWrite = false;
    let createWritableCalls = 0;
    const opfs = createMockOpfs({
      onCreateWritable: async (name) => {
        createWritableCalls++;
        if (blockWrite && (name === 'nk-gen' || name === 'nk-clean')) {
          await new Promise<void>(() => {});
        }
      },
    });
    const mock = createMockExt({ origin: 'chrome' });
    await withMockNavigatorOpfs(opfs.root, async () => {
      const ctrl = createBackgroundController(mock.api, makeFetch(fx));
      await ctrl.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
      blockWrite = true;
      createWritableCalls = 0;
      const race = await Promise.race([
        ctrl.handleMessage({ type: 'setTheme', theme: 'dark' }),
        new Promise<{ timeout: true }>((r) => setTimeout(() => r({ timeout: true }), 4000)),
      ]);
      assert.equal('timeout' in race, false, 'hung recordGen createWritable must time out');
      const callsAfter = createWritableCalls;
      const lk = await Promise.race([
        ctrl.handleMessage({ type: 'lock' }),
        new Promise<{ timeout: true }>((r) => setTimeout(() => r({ timeout: true }), 1000)),
      ]);
      assert.equal('timeout' in lk, false, 'lock after recordGen timeout must finish immediately');
      assert.equal(createWritableCalls, callsAfter, 'must skip OPFS createWritable after timeout');
    });
  });

  it('late finish of timed-out backup move never clears storage or leaves usable backup', { timeout: 10000 }, async () => {
    const fx = await makeFixture();
    let releaseMove!: () => void;
    const moveGate = new Promise<void>((r) => { releaseMove = r; });
    const opfs = createMockOpfs({
      onMove: async (from, to) => {
        if (from === 'nk-backup.tmp' && to === 'nk-backup.json') {
          await moveGate;
        }
      },
    });
    const mock = createMockExt({ origin: 'chrome' });
    await withMockNavigatorOpfs(createMockOpfs().root, async () => {
      const seed = createBackgroundController(mock.api, makeFetch(fx));
      await seed.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
    });
    mock.sessionData.clear();
    mock.calls.clear = 0;

    await withMockNavigatorOpfs(opfs.root, async () => {
      const ctrl = createBackgroundController(mock.api, makeFetch(fx));
      const race = await Promise.race([
        ctrl.handleMessage({ type: 'setTheme', theme: 'dark' }),
        new Promise<{ timeout: true }>((r) => setTimeout(() => r({ timeout: true }), 4000)),
      ]);
      assert.equal('timeout' in race, false, 'hung move() must time out');
      assert.equal((race as { ok: boolean }).ok, false);
      assert.equal(mock.calls.clear, 0);

      // Now let the late move finish; must NOT clear storage.local and must clean up nk-backup.json.
      releaseMove();
      await new Promise((r) => setTimeout(r, 50));
      assert.equal(mock.calls.clear, 0, 'late move must never trigger storage.local.clear()');
      assert.equal(opfs.files.has('nk-backup.json'), false, 'late backup must be removed after timeout');
      assert.equal(opfs.files.has('nk-backup.tmp'), false, 'tmp file must be removed after timeout');
    });
  });

  it('getDirectory rejecting once keeps healthy account usable and retries backup check later', async () => {
    const fx = await makeFixture();
    const opfs = createMockOpfs();
    const mock = createMockExt({ origin: 'chrome' });
    await withMockNavigatorOpfs(opfs.root, async () => {
      const seed = createBackgroundController(mock.api, makeFetch(fx));
      await seed.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
    });
    // Place an older backup that should be deleted once OPFS works again.
    opfs.files.set('nk-backup.json', makeEnvelope({ [LOCAL_EPOCH]: 0 }, { gen: 0, epoch: 0, deviceId: 'old' }));
    mock.sessionData.clear();

    let failsLeft = 1;
    await withMockNavigatorGetDirectory(
      async () => {
        if (failsLeft-- > 0) throw new Error('SecurityError: OPFS unavailable');
        return opfs.root;
      },
      async () => {
        const ctrl = createBackgroundController(mock.api, makeFetch(fx));
        const st1 = await ctrl.handleMessage({ type: 'getState' });
        assert.equal(st1.ok, true, 'healthy complete account must open even when getDirectory rejects');
        assert.equal(st1.state?.email, TEST_EMAIL);
        assert.equal(opfs.files.has('nk-backup.json'), true, 'backup check still pending');

        const st2 = await ctrl.handleMessage({ type: 'getState' });
        assert.equal(st2.ok, true);
        assert.equal(opfs.files.has('nk-backup.json'), false, 'backup check retried and cleaned older backup');
      },
    );
  });

  it('getDirectory hanging on start keeps healthy account usable promptly', { timeout: 10000 }, async () => {
    const fx = await makeFixture();
    const mock = createMockExt({ origin: 'chrome' });
    await withMockNavigatorOpfs(createMockOpfs().root, async () => {
      const seed = createBackgroundController(mock.api, makeFetch(fx));
      await seed.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
    });
    mock.sessionData.clear();

    await withMockNavigatorGetDirectory(
      () => new Promise<FileSystemDirectoryHandle>(() => {}),
      async () => {
        const ctrl = createBackgroundController(mock.api, makeFetch(fx));
        const race = await Promise.race([
          ctrl.handleMessage({ type: 'getState' }),
          new Promise<{ timeout: true }>((r) => setTimeout(() => r({ timeout: true }), 4000)),
        ]);
        assert.equal('timeout' in race, false, 'hung getDirectory must time out');
        const st = race as { ok: boolean; state?: { email?: string | null; screen?: string } };
        assert.equal(st.ok, true, 'healthy account must still open when getDirectory hangs');
        assert.equal(st.state?.email, TEST_EMAIL);
        assert.equal(st.state?.screen, 'locked');
      },
    );
  });

  it('OPFS read failure keeps healthy account open, but shows error screen without complete account', async () => {
    const fx = await makeFixture();
    const opfs = createMockOpfs({
      onRead: async (name) => {
        if (name === 'nk-backup.json') throw new Error('IO error');
      },
    });
    opfs.files.set('nk-backup.json', '{"v":1}');
    const mock = createMockExt({ origin: 'chrome' });
    await withMockNavigatorOpfs(createMockOpfs().root, async () => {
      const seed = createBackgroundController(mock.api, makeFetch(fx));
      await seed.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
    });
    mock.sessionData.clear();

    await withMockNavigatorOpfs(opfs.root, async () => {
      const ctrl1 = createBackgroundController(mock.api, makeFetch(fx));
      const st1 = await ctrl1.handleMessage({ type: 'getState' });
      assert.equal(st1.ok, true, 'complete healthy account must not be hidden by OPFS read error');
      assert.equal(st1.state?.email, TEST_EMAIL);

      mock.localData.delete(LOCAL_ACCOUNT);
      const ctrl2 = createBackgroundController(mock.api, makeFetch(fx));
      await assert.rejects(
        () => ctrl2.handleMessage({ type: 'getState' }),
        /backup/i,
        'missing account with unreadable backup must show recovery screen, never setup',
      );
    });
  });

  it('signOut and resetLocal clear storage even when backup delete fails, and never restore after restart', async () => {
    const fx = await makeFixture();
    let blockDelete = true;
    const opfs = createMockOpfs({
      onRemove: (name) => {
        if (blockDelete && name === 'nk-backup.json') return 'ignored';
      },
    });
    const mock = createMockExt({ origin: 'chrome' });
    await withMockNavigatorOpfs(opfs.root, async () => {
      const ctrl1 = createBackgroundController(mock.api, makeFetch(fx));
      await ctrl1.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
      const snap = Object.fromEntries(mock.localData);
      opfs.files.set('nk-backup.json', makeEnvelope(snap, { gen: 1, epoch: 1 }));

      const so = await ctrl1.handleMessage({ type: 'signOut' });
      assert.equal(so.ok, false);
      assert.equal(mock.localData.has(LOCAL_ACCOUNT), false, 'signOut must clear account even when backup delete fails');
      assert.equal(mock.localData.has(LOCAL_SYNC_CACHE), false, 'signOut must clear syncCache even when backup delete fails');
      assert.equal(mock.localData.get(LOCAL_SIGNING_OUT), true);
      assert.equal(so.state?.screen, 'locked', 'unfinished sign-out without account must keep Sign out again screen');
      assert.equal(Boolean(so.state?.signOutNote), true, 'unfinished sign-out note must show without account');

      // Restart while backup delete still fails: signingOut checked FIRST, never restores signed-out account!
      mock.sessionData.clear();
      const ctrl2 = createBackgroundController(mock.api, makeFetch(fx));
      const st2 = await ctrl2.handleMessage({ type: 'getState' });
      assert.equal(mock.localData.has(LOCAL_ACCOUNT), false, 'signed-out account must never return from backup');
      assert.equal(st2.state?.screen, 'locked');
      assert.equal(Boolean(st2.state?.signOutNote), true);

      // New connect must be refused while signingOut mark is still active.
      const connBlocked = await ctrl2.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
      assert.equal(connBlocked.ok, false);
      assert.equal(mock.localData.has(LOCAL_ACCOUNT), false);

      // Delete now succeeds -> cleanup finishes and reaches setup.
      blockDelete = false;
      const so2 = await ctrl2.handleMessage({ type: 'signOut' });
      assert.equal(so2.ok, true);
      assert.equal(so2.state?.screen, 'setup');
      assert.equal(opfs.files.has('nk-backup.json'), false);
      assert.equal(mock.localData.has(LOCAL_SIGNING_OUT), false);
    });

    // Same contract for resetLocal when backup delete fails.
    blockDelete = true;
    const mock2 = createMockExt({ origin: 'chrome' });
    const opfs2 = createMockOpfs({
      onRemove: (name) => {
        if (blockDelete && name === 'nk-backup.json') throw new Error('busy');
      },
    });
    await withMockNavigatorOpfs(opfs2.root, async () => {
      const ctrl1 = createBackgroundController(mock2.api, makeFetch(fx));
      await ctrl1.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
      opfs2.files.set('nk-backup.json', makeEnvelope(Object.fromEntries(mock2.localData), { gen: 1, epoch: 1 }));

      const r = await ctrl1.handleMessage({ type: 'resetLocal' });
      assert.equal(r.ok, false);
      assert.equal(mock2.localData.has(LOCAL_ACCOUNT), false, 'resetLocal must clear account even when backup delete fails');
      assert.equal(mock2.localData.has(LOCAL_SYNC_CACHE), false);
      assert.equal(mock2.localData.get(LOCAL_SIGNING_OUT), true);

      mock2.sessionData.clear();
      const ctrl2 = createBackgroundController(mock2.api, makeFetch(fx));
      const st2 = await ctrl2.handleMessage({ type: 'getState' });
      assert.equal(mock2.localData.has(LOCAL_ACCOUNT), false, 'reset account must never return from backup');
      assert.equal(Boolean(st2.state?.signOutNote), true);
    });
  });

  it('when OPFS cannot be opened, signOut and resetLocal still clear storage and end with a note', async () => {
    const fx = await makeFixture();
    const mock = createMockExt({ origin: 'chrome' });
    await withMockNavigatorOpfs(createMockOpfs().root, async () => {
      const seed = createBackgroundController(mock.api, makeFetch(fx));
      await seed.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
    });

    await withMockNavigatorGetDirectory(
      async () => { throw new Error('SecurityError: OPFS denied'); },
      async () => {
        const ctrl = createBackgroundController(mock.api, makeFetch(fx));
        const so = await ctrl.handleMessage({ type: 'signOut' });
        assert.equal(so.ok, false);
        assert.equal(mock.localData.has(LOCAL_ACCOUNT), false, 'signOut must clear account even if OPFS cannot open');
        assert.equal(mock.localData.has(LOCAL_SYNC_CACHE), false);
        assert.equal(mock.localData.get(LOCAL_SIGNING_OUT), true);
        assert.equal(Boolean(so.state?.signOutNote), true);
        assert.equal(so.state?.screen, 'locked');
      },
    );

    const mock2 = createMockExt({ origin: 'chrome' });
    await withMockNavigatorOpfs(createMockOpfs().root, async () => {
      const seed = createBackgroundController(mock2.api, makeFetch(fx));
      await seed.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
    });

    await withMockNavigatorGetDirectory(
      async () => { throw new Error('SecurityError: OPFS denied'); },
      async () => {
        const ctrl = createBackgroundController(mock2.api, makeFetch(fx));
        const r = await ctrl.handleMessage({ type: 'resetLocal' });
        assert.equal(r.ok, false);
        assert.equal(mock2.localData.has(LOCAL_ACCOUNT), false, 'resetLocal must clear account even if OPFS cannot open');
        assert.equal(mock2.localData.has(LOCAL_SYNC_CACHE), false);
        assert.equal(mock2.localData.get(LOCAL_SIGNING_OUT), true);
        assert.ok(r.ok === false && r.error.length > 0);
      },
    );
  });

  it('aborts writable stream before removing tmp and stops retrying heal after QuotaExceededError in same session', async () => {
    const fx = await makeFixture();
    const events: string[] = [];
    let tmpCreateWritableCalls = 0;
    let removeCallsDuringSignOut = 0;
    let inSignOut = false;
    const files = new Map<string, string>();
    const notFound = (name: string) => Object.assign(new Error(`Missing ${name}`), { name: 'NotFoundError' });
    const root = {
      kind: 'directory' as const,
      name: '',
      async getFileHandle(name: string, opts?: { create?: boolean }) {
        if (!files.has(name)) {
          if (opts?.create) files.set(name, '');
          else throw notFound(name);
        }
        return {
          kind: 'file' as const,
          name,
          async getFile() {
            if (!files.has(name)) throw notFound(name);
            return new File([files.get(name)!], name);
          },
          async createWritable() {
            if (name === 'nk-backup.tmp') {
              tmpCreateWritableCalls += 1;
              events.push('createWritable:tmp');
            }
            return {
              async write() {
                if (name === 'nk-backup.tmp') {
                  events.push('write:tmp');
                  throw Object.assign(new Error('QuotaExceededError'), { name: 'QuotaExceededError' });
                }
              },
              async close() {},
              async abort() {
                if (name === 'nk-backup.tmp') events.push('abort:tmp');
              },
            } as unknown as FileSystemWritableFileStream;
          },
          async move() {},
          async isSameEntry() { return false; },
        };
      },
      async removeEntry(name: string) {
        if (inSignOut && name === 'nk-backup.tmp') removeCallsDuringSignOut += 1;
        if (name === 'nk-backup.tmp') events.push('remove:tmp');
        if (!files.has(name)) throw notFound(name);
        files.delete(name);
      },
      entries() { return files.keys(); },
      async *keys() { yield* [...files.keys()]; },
    } as unknown as FileSystemDirectoryHandle;

    const mock = createMockExt({ origin: 'chrome' });
    await withMockNavigatorOpfs(createMockOpfs().root, async () => {
      const seed = createBackgroundController(mock.api, makeFetch(fx));
      await seed.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
    });
    // Simulate restart with nk-clean missing (damaged) and nk-gen present.
    mock.sessionData.clear();
    files.set('nk-gen', '1');

    await withMockNavigatorOpfs(root, async () => {
      const ctrl = createBackgroundController(mock.api, makeFetch(fx));
      const r1 = await ctrl.handleMessage({ type: 'setTheme', theme: 'dark' });
      assert.equal(r1.ok, false);
      const healEvents = events.slice(events.indexOf('createWritable:tmp'));
      const abortIdx = healEvents.indexOf('abort:tmp');
      const removeIdx = healEvents.indexOf('remove:tmp');
      assert.ok(abortIdx >= 0, `expected abort:tmp before remove:tmp, got ${JSON.stringify(healEvents)}`);
      assert.ok(removeIdx < 0 || abortIdx < removeIdx, `abort:tmp must happen before remove:tmp: ${JSON.stringify(healEvents)}`);
      assert.equal(tmpCreateWritableCalls, 1);

      // Subsequent writes in the same session must not hammer createWritable('nk-backup.tmp') again.
      const r2 = await ctrl.handleMessage({ type: 'setTheme', theme: 'light' });
      assert.equal(r2.ok, false);
      assert.equal(tmpCreateWritableCalls, 1, 'must not retry heal backup write after QuotaExceededError in same session');

      // signOut must still check/clear OPFS backups and clear storage.local cleanly.
      inSignOut = true;
      const so = await ctrl.handleMessage({ type: 'signOut' });
      assert.equal(so.ok, true);
      assert.equal(removeCallsDuringSignOut, 1, 'signOut must still run clearBackupsChecked');
      assert.equal(mock.localData.has(LOCAL_ACCOUNT), false);
    });
  });

  it('reset fallback with leftover backup writes signingOut and never restores after restart (nor via lower epoch)', async () => {
    const fx = await makeFixture();
    const mock = createMockExt({ origin: 'chrome' });
    const seedCtrl = createBackgroundController(mock.api, makeFetch(fx));
    await withMockNavigatorOpfs(createMockOpfs().root, async () => {
      await seedCtrl.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
    });

    const staleBackup = makeEnvelope(
      Object.fromEntries(mock.localData),
      { gen: 5, epoch: 3 },
    );
    const stubborn = createMockOpfs({
      onRemove: (name) => {
        if (name === 'nk-backup.json') return 'ignored';
      },
    });
    stubborn.files.set('nk-backup.json', staleBackup);
    stubborn.files.set('nk-gen', '5');

    await withMockNavigatorOpfs(stubborn.root, async () => {
      await assert.rejects(() => clearLocalFallback(mock.api), /present|clear/i);
    });
    assert.equal(mock.localData.has(LOCAL_ACCOUNT), false);
    assert.equal(mock.localData.get(LOCAL_SIGNING_OUT), true, 'reset fallback must mark signingOut when OPFS clear fails');

    // Restart with backup still present: must NOT restore account A.
    mock.sessionData.clear();
    await withMockNavigatorOpfs(stubborn.root, async () => {
      const restarted = createBackgroundController(mock.api, makeFetch(fx));
      const st = await restarted.handleMessage({ type: 'getState' });
      assert.equal(st.state?.screen, 'locked', 'unfinished sign-out stays on locked recovery screen with note');
      assert.equal(Boolean(st.state?.signOutNote), true, 'unfinished sign-out note must be shown');
      assert.equal(mock.localData.has(LOCAL_ACCOUNT), false);
    });

    // Even without signingOut (e.g. only Date.now() epoch left after clear), lower backup epoch must be ignored.
    mock.localData.delete(LOCAL_SIGNING_OUT);
    mock.localData.delete(LOCAL_STORAGE_GEN);
    mock.localData.set(LOCAL_EPOCH, Date.now());
    mock.sessionData.clear();
    const removable = createMockOpfs();
    removable.files.set('nk-backup.json', staleBackup);
    await withMockNavigatorOpfs(removable.root, async () => {
      const restarted = createBackgroundController(mock.api, makeFetch(fx));
      const st = await restarted.handleMessage({ type: 'getState' });
      assert.equal(st.state?.screen, 'setup', 'backup with lower epoch must never restore after reset fallback');
      assert.equal(mock.localData.has(LOCAL_ACCOUNT), false);
      assert.equal(removable.files.has('nk-backup.json'), false, 'stale backup must be deleted');
    });
  });

  it('stale backup from another account never restores over a complete new account regardless of gen or epoch', async () => {
    const fxA = await makeFixture();
    const mockA = createMockExt({ origin: 'chrome' });
    await withMockNavigatorOpfs(createMockOpfs().root, async () => {
      const cA = createBackgroundController(mockA.api, makeFetch(fxA));
      const rA = await cA.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
      assert.equal(rA.ok, true);
    });
    const backupA = makeEnvelope(Object.fromEntries(mockA.localData), {
      gen: 5,
      epoch: 10,
      deviceId: 'device-old',
    });

    // New account B has lower gen (1) and even lower epoch (2) (clock skew case).
    const fxB = await makeFixture();
    const mockB = createMockExt({ origin: 'chrome' });
    await withMockNavigatorOpfs(createMockOpfs().root, async () => {
      const cB = createBackgroundController(mockB.api, makeFetch(fxB));
      const rB = await cB.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
      assert.equal(rB.ok, true);
    });
    const acctB = { ...(mockB.localData.get(LOCAL_ACCOUNT) as StoredAccount), email: 'new@example.test', deviceId: 'device-new' };
    mockB.localData.set(LOCAL_ACCOUNT, acctB);
    mockB.localData.set(LOCAL_STORAGE_GEN, 1);
    mockB.localData.set(LOCAL_EPOCH, 2);
    mockB.localData.delete(LOCAL_SIGNING_OUT);
    mockB.sessionData.clear();

    const opfs = createMockOpfs();
    opfs.files.set('nk-backup.json', backupA);
    await withMockNavigatorOpfs(opfs.root, async () => {
      const restarted = createBackgroundController(mockB.api, makeFetch(fxB));
      const st = await restarted.handleMessage({ type: 'getState' });
      const after = mockB.localData.get(LOCAL_ACCOUNT) as StoredAccount | undefined;
      assert.equal(after?.deviceId, acctB.deviceId, `account A backup must never overwrite complete account B (got ${after?.email}, screen=${st.state?.screen})`);
      assert.equal(st.state?.screen, 'locked');
      assert.equal(after?.email, 'new@example.test');
      assert.equal(opfs.files.has('nk-backup.json'), false, 'stale backup from different device must be removed');
    });
  });

  it('sync answering disabled while Lock waits in the queue keeps disabled and refuses offline unlock', async () => {
    const fx = await makeFixture();
    let disabled = false;
    let offline = false;
    let releaseQueueHold!: () => void;
    let queueHoldActive!: () => void;
    const holdPromise = new Promise<void>((r) => { releaseQueueHold = r; });
    const holdStarted = new Promise<void>((r) => { queueHoldActive = r; });
    let holdNextThemeSet = false;
    let tokenHit!: () => void;
    let allowTokenReturn!: () => void;
    const tokenHitP = new Promise<void>((r) => { tokenHit = r; });
    const allowTokenReturnP = new Promise<void>((r) => { allowTokenReturn = r; });

    const mock = createMockExt({
      origin: 'chrome',
      hooks: {
        onLocalSet: async (items) => {
          if (holdNextThemeSet && LOCAL_PREFS in items) {
            holdNextThemeSet = false;
            queueHoldActive();
            await holdPromise;
          }
        },
      },
    });
    const base = makeFetch(fx);
    const fetchImpl: typeof fetch = async (input, init) => {
      if (offline) throw new TypeError('Failed to fetch');
      const url = typeof input === 'string' ? input : input.toString();
      if (disabled && url.includes('/api/sync')) {
        return new Response('{}', { status: 401, headers: { 'content-type': 'application/json' } });
      }
      if (disabled && url.includes('/connect/token')) {
        tokenHit();
        await allowTokenReturnP;
        return new Response(
          JSON.stringify({ message: 'This user has been disabled' }),
          { status: 400, headers: { 'content-type': 'application/json' } },
        );
      }
      return base(input, init);
    };

    await withMockNavigatorOpfs(createMockOpfs().root, async () => {
      const ctrl = createBackgroundController(mock.api, fetchImpl);
      const conn = await ctrl.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
      assert.equal(conn.ok, true);

      // Start sync first so it passes its initial queue read, pause it at /connect/token,
      // hold the write queue with setTheme, release /connect/token -> disabled (queues behind theme),
      // then queue lock behind sync.
      disabled = true;
      const syncP = ctrl.handleMessage({ type: 'sync' });
      await tokenHitP;

      holdNextThemeSet = true;
      const themeP = ctrl.handleMessage({ type: 'setTheme', theme: 'dark' });
      await holdStarted;

      allowTokenReturn();
      await new Promise((r) => setTimeout(r, 30));

      const lockP = ctrl.handleMessage({ type: 'lock' });
      await new Promise((r) => setTimeout(r, 20));
      releaseQueueHold();

      await Promise.all([themeP, syncP, lockP]);
      const st = await ctrl.handleMessage({ type: 'getState' });
      assert.equal(st.state?.lockReason?.kind, 'disabled', 'manual lock queued behind disabled sync must keep disabled');

      offline = true;
      const off = await ctrl.handleMessage({ type: 'unlock', masterPassword: TEST_PW, stayDuration: '4h' });
      assert.equal(off.ok, false, 'disabled account must never unlock offline');
    });
  });

  it('session.get throwing on lock, signOut, and resetLocal still clears session key and preserves readable unsaved', async () => {
    const fx = await makeFixture();
    let throwOnKeyRead = false;
    let throwOnAllSessionGet = false;
    let sessionClearCalls = 0;
    let sessionRemoveCalls = 0;
    const mock = createMockExt({
      origin: 'chrome',
      hooks: {
        onSessionGet: (keys) => {
          if (throwOnAllSessionGet) throw new Error('session read failed');
          if (throwOnKeyRead && Array.isArray(keys) && keys.includes('userKeyB64')) {
            throw new Error('session key read failed');
          }
        },
        onSessionClear: () => {
          sessionClearCalls++;
        },
        onSessionRemove: () => {
          sessionRemoveCalls++;
        },
      },
    });

    await withMockNavigatorOpfs(createMockOpfs().root, async () => {
      const ctrl = createBackgroundController(mock.api, makeFetch(fx));
      await ctrl.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });

      // lock when key read throws must still clear session AND keep unsaved epoch readable.
      mock.sessionData.set('unsaved', { epoch: 999, lockReason: { kind: 'manual', at: 1 } });
      throwOnKeyRead = true;
      sessionClearCalls = 0;
      sessionRemoveCalls = 0;
      await ctrl.handleMessage({ type: 'lock' }).catch(() => null);
      assert.equal(sessionClearCalls, 0, 'lock must not call session.clear (would race signOut on save keys)');
      assert.ok(sessionRemoveCalls >= 1, 'lock must call session.remove even when readSessionRaw throws');
      assert.equal(mock.sessionData.has('userKeyB64'), false, 'session key must be cleared');
      assert.ok((mock.localData.get(LOCAL_EPOCH) as number) >= 1000, 'unsaved epoch must not be lost when readSessionRaw throws');
      throwOnKeyRead = false;

      // signOut when all session.get throws must still clear session and account.
      await ctrl.handleMessage({ type: 'unlock', masterPassword: TEST_PW, stayDuration: '4h' });
      throwOnAllSessionGet = true;
      sessionClearCalls = 0;
      await ctrl.handleMessage({ type: 'signOut' }).catch(() => null);
      assert.ok(sessionClearCalls >= 1, 'signOut must call session.clear even when session.get throws');
      assert.equal(mock.sessionData.has('userKeyB64'), false);
      assert.equal(mock.localData.has(LOCAL_ACCOUNT), false);
      throwOnAllSessionGet = false;

      // resetLocal when all session.get throws must still clear session and account.
      await ctrl.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
      throwOnAllSessionGet = true;
      sessionClearCalls = 0;
      await ctrl.handleMessage({ type: 'resetLocal' }).catch(() => null);
      assert.ok(sessionClearCalls >= 1, 'resetLocal must call session.clear even when session.get throws');
      assert.equal(mock.sessionData.has('userKeyB64'), false);
      assert.equal(mock.localData.has(LOCAL_ACCOUNT), false);
      throwOnAllSessionGet = false;
    });
  });

  it('late write waits for abort before removing tmp, late move cleans up backup, and missing move skips heal', async () => {
    const fx = await makeFixture();
    const { createStorageHealer } = await import('../src/background/storage-heal.js');

    // 1. Late write: w.write resolves after timeout while w.abort is still pending.
    {
      const files = new Map<string, string>();
      const events: string[] = [];
      let resolveLateWrite!: () => void;
      let resolveAbort!: () => void;
      const notFound = (name: string) => Object.assign(new Error(`missing ${name}`), { name: 'NotFoundError' });
      const root = {
        kind: 'directory' as const,
        name: '',
        async getFileHandle(name: string, opts?: { create?: boolean }) {
          if (!files.has(name)) {
            if (opts?.create) files.set(name, '');
            else throw notFound(name);
          }
          return {
            kind: 'file' as const,
            name,
            async getFile() { return new File([files.get(name) ?? ''], name); },
            async createWritable() {
              return {
                write() {
                  if (name === 'nk-backup.tmp') {
                    return new Promise<void>((r) => { resolveLateWrite = r; });
                  }
                  return Promise.resolve();
                },
                async close() {},
                abort() {
                  events.push('abort:start');
                  return new Promise<void>((r) => { resolveAbort = () => { events.push('abort:end'); r(); }; });
                },
              } as unknown as FileSystemWritableFileStream;
            },
            async move() {},
            async isSameEntry() { return false; },
          };
        },
        async removeEntry(name: string) {
          events.push(`remove:${name}`);
          if (!files.has(name)) throw notFound(name);
          files.delete(name);
        },
        entries() { return files.keys(); },
        async *keys() { yield* [...files.keys()]; },
      } as unknown as FileSystemDirectoryHandle;

      const mock = createMockExt({ origin: 'chrome' });
      mock.localData.set(LOCAL_EPOCH, 1);
      await withMockNavigatorOpfs(root, async () => {
        files.set('nk-gen', '1');
        const healer = createStorageHealer(mock.api);
        assert.equal(await healer.checkNeedsHeal(1), true);
        const healed = await healer.healNow({ gen: 1, epoch: 1, deviceId: null });
        assert.equal(healed, false);
        assert.equal(mock.calls.clear, 0, 'storage.local must not be cleared on write timeout');
        // Late write resolves BEFORE abort completes -> removeEntry must NOT fire yet!
        resolveLateWrite();
        await new Promise((r) => setTimeout(r, 40));
        assert.equal(events.includes('remove:nk-backup.tmp'), false, `remove ran before abort finished: ${JSON.stringify(events)}`);
        resolveAbort();
        await new Promise((r) => setTimeout(r, 40));
        const endIdx = events.indexOf('abort:end');
        const remIdx = events.indexOf('remove:nk-backup.tmp');
        assert.ok(endIdx >= 0 && remIdx > endIdx, `expected abort:end before remove:nk-backup.tmp, got ${JSON.stringify(events)}`);
      });
    }

    // 2. Late move: tmp.move resolves after timeout, leaving storage.local intact and removing late backup.
    {
      const files = new Map<string, string>();
      let resolveLateMove!: () => void;
      const notFound = (name: string) => Object.assign(new Error(`missing ${name}`), { name: 'NotFoundError' });
      const root = {
        kind: 'directory' as const,
        name: '',
        async getFileHandle(name: string, opts?: { create?: boolean }) {
          if (!files.has(name)) {
            if (opts?.create) files.set(name, '');
            else throw notFound(name);
          }
          return {
            kind: 'file' as const,
            name,
            async getFile() { return new File([files.get(name) ?? ''], name); },
            async createWritable() {
              let buf = '';
              return {
                async write(c: unknown) { buf += String(c); },
                async close() { files.set(name, buf); },
                async abort() {},
              } as unknown as FileSystemWritableFileStream;
            },
            move(dest: string) {
              return new Promise<void>((r) => {
                resolveLateMove = () => {
                  files.set(dest, files.get(name) ?? '');
                  files.delete(name);
                  r();
                };
              });
            },
            async isSameEntry() { return false; },
          };
        },
        async removeEntry(name: string) {
          if (!files.has(name)) throw notFound(name);
          files.delete(name);
        },
        entries() { return files.keys(); },
        async *keys() { yield* [...files.keys()]; },
      } as unknown as FileSystemDirectoryHandle;

      const mock = createMockExt({ origin: 'chrome' });
      mock.localData.set(LOCAL_EPOCH, 1);
      await withMockNavigatorOpfs(root, async () => {
        files.set('nk-gen', '1');
        const healer = createStorageHealer(mock.api);
        assert.equal(await healer.checkNeedsHeal(1), true);
        const healed = await healer.healNow({ gen: 1, epoch: 1, deviceId: null });
        assert.equal(healed, false);
        assert.equal(mock.calls.clear, 0, 'storage.local must not be cleared on move timeout');
        resolveLateMove();
        await new Promise((r) => setTimeout(r, 40));
        assert.equal(files.has('nk-backup.json'), false, 'late move backup must be removed');
        assert.equal(files.has('nk-backup.tmp'), false, 'late move tmp must be removed');
      });
    }

    // 3. Missing move(): no non-atomic fallback, returns false, clears nothing.
    {
      const files = new Map<string, string>();
      const notFound = (name: string) => Object.assign(new Error(`missing ${name}`), { name: 'NotFoundError' });
      const root = {
        kind: 'directory' as const,
        name: '',
        async getFileHandle(name: string, opts?: { create?: boolean }) {
          if (!files.has(name)) {
            if (opts?.create) files.set(name, '');
            else throw notFound(name);
          }
          return {
            kind: 'file' as const,
            name,
            async getFile() { return new File([files.get(name) ?? ''], name); },
            async createWritable() {
              let buf = '';
              return {
                async write(c: unknown) { buf += String(c); },
                async close() { files.set(name, buf); },
                async abort() {},
              } as unknown as FileSystemWritableFileStream;
            },
            async isSameEntry() { return false; },
          };
        },
        async removeEntry(name: string) {
          if (!files.has(name)) throw notFound(name);
          files.delete(name);
        },
        entries() { return files.keys(); },
        async *keys() { yield* [...files.keys()]; },
      } as unknown as FileSystemDirectoryHandle;

      const mock = createMockExt({ origin: 'chrome' });
      mock.localData.set(LOCAL_ACCOUNT, { email: TEST_EMAIL });
      mock.localData.set(LOCAL_EPOCH, 1);
      await withMockNavigatorOpfs(root, async () => {
        files.set('nk-gen', '1');
        const healer = createStorageHealer(mock.api);
        assert.equal(await healer.checkNeedsHeal(1), true);
        const healed = await healer.healNow({ gen: 1, epoch: 1, deviceId: null });
        assert.equal(healed, false, 'healNow must refuse healing without atomic move()');
        assert.equal(mock.calls.clear, 0, 'storage.local must not be cleared without atomic move()');
        assert.equal(files.has('nk-backup.json'), false, 'must not write non-atomic nk-backup.json');
      });
    }
    void fx;
  });

  it('empty storage with OPFS refused or hanging shows setup, allows sign-in, and ignores old backup when OPFS returns', { timeout: 15000 }, async () => {
    const fxA = await makeFixture();
    const mockSeed = createMockExt({ origin: 'chrome' });
    await withMockNavigatorOpfs(createMockOpfs().root, async () => {
      const cA = createBackgroundController(mockSeed.api, makeFetch(fxA));
      await cA.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
    });
    const oldBackupA = makeEnvelope(Object.fromEntries(mockSeed.localData), {
      gen: 3,
      epoch: 5,
      deviceId: 'old-device-a',
    });

    // 1. Fresh empty profile with getDirectory always rejecting: must show setup (not error screen).
    const mock = createMockExt({ origin: 'chrome' });
    let dirCalls = 0;
    await withMockNavigatorGetDirectory(
      async () => {
        dirCalls++;
        throw new Error('SecurityError: OPFS denied');
      },
      async () => {
        const ctrl = createBackgroundController(mock.api, makeFetch(fxA));
        const st = await ctrl.handleMessage({ type: 'getState' });
        assert.equal(st.ok, true);
        assert.equal(st.state?.screen, 'setup', 'empty storage with OPFS refused must show setup');
        assert.ok(dirCalls >= 2, `expected OPFS retry on empty storage, got ${dirCalls} call(s)`);

        // User signs in to new account B while OPFS is still failing.
        const conn = await ctrl.handleMessage({
          type: 'connect',
          serverUrl: TEST_URL,
          email: TEST_EMAIL,
          masterPassword: TEST_PW,
          stayDuration: '4h',
        });
        assert.equal(conn.ok, true, 'sign-in must succeed even when OPFS is refused');
      },
    );

    const acctB = { ...(mock.localData.get(LOCAL_ACCOUNT) as StoredAccount), email: 'newb@example.test', deviceId: 'new-device-b' };
    mock.localData.set(LOCAL_ACCOUNT, acctB);
    mock.sessionData.clear();

    // 2. OPFS comes back with old backup from account A -> account B stays, old backup deleted.
    const opfsBack = createMockOpfs();
    opfsBack.files.set('nk-backup.json', oldBackupA);
    await withMockNavigatorOpfs(opfsBack.root, async () => {
      const restarted = createBackgroundController(mock.api, makeFetch(fxA));
      const st = await restarted.handleMessage({ type: 'getState' });
      assert.equal(st.ok, true);
      assert.equal((mock.localData.get(LOCAL_ACCOUNT) as StoredAccount)?.deviceId, 'new-device-b');
      assert.equal(opfsBack.files.has('nk-backup.json'), false, 'old backup must be deleted once OPFS returns');
    });

    // 3. Fresh empty profile with getDirectory hanging: must time out and show setup.
    const mockHang = createMockExt({ origin: 'chrome' });
    await withMockNavigatorGetDirectory(
      () => new Promise<FileSystemDirectoryHandle>(() => {}),
      async () => {
        const ctrl = createBackgroundController(mockHang.api, makeFetch(fxA));
        const st = await ctrl.handleMessage({ type: 'getState' });
        assert.equal(st.ok, true);
        assert.equal(st.state?.screen, 'setup', 'empty storage with hanging OPFS must show setup');
      },
    );
  });

  it('signOut and resetLocal write signingOut before OPFS/storage cleanup so kill mid-erase finishes on restart', async () => {
    const fx = await makeFixture();
    for (const action of ['signOut', 'resetLocal'] as const) {
      const events: string[] = [];
      let simulateRefusedMark = false;
      const opfs = createMockOpfs({
        onRemove: (name) => {
          events.push(`opfs.remove:${name}`);
        },
      });
      const mock = createMockExt({
        origin: 'chrome',
        hooks: {
          onLocalSet: (items) => {
            if (items[LOCAL_SIGNING_OUT] === true) {
              events.push('local.set:signingOut');
              if (simulateRefusedMark) throw new Error('QuotaExceededError');
            }
          },
          onLocalClear: () => {
            events.push('local.clear');
          },
        },
      });

      await withMockNavigatorOpfs(opfs.root, async () => {
        const ctrl = createBackgroundController(mock.api, makeFetch(fx));
        await ctrl.handleMessage({
          type: 'connect',
          serverUrl: TEST_URL,
          email: TEST_EMAIL,
          masterPassword: TEST_PW,
          stayDuration: '4h',
        });
        opfs.files.set('nk-backup.json', makeEnvelope(Object.fromEntries(mock.localData)));
        events.length = 0;

        const res = await ctrl.handleMessage({ type: action });
        assert.equal(res.ok, true);
        const markIdx = events.indexOf('local.set:signingOut');
        const opfsIdx = events.findIndex((e) => e.startsWith('opfs.remove:'));
        const clearIdx = events.indexOf('local.clear');
        assert.ok(markIdx >= 0, `${action}: must write signingOut before cleanup (${JSON.stringify(events)})`);
        assert.ok(opfsIdx < 0 || markIdx < opfsIdx, `${action}: signingOut must precede OPFS delete (${JSON.stringify(events)})`);
        assert.ok(clearIdx >= 0 && markIdx < clearIdx, `${action}: signingOut must precede storage clear (${JSON.stringify(events)})`);

        // A refused signingOut mark must not stop or fail the rest of sign-out / reset.
        await ctrl.handleMessage({
          type: 'connect',
          serverUrl: TEST_URL,
          email: TEST_EMAIL,
          masterPassword: TEST_PW,
          stayDuration: '4h',
        });
        opfs.files.set('nk-backup.json', makeEnvelope(Object.fromEntries(mock.localData)));
        simulateRefusedMark = true;
        const res2 = await ctrl.handleMessage({ type: action });
        assert.equal(res2.ok, true, `${action}: refused signingOut mark must not block cleanup`);
        assert.equal(mock.localData.has(LOCAL_ACCOUNT), false);
        assert.equal(opfs.files.has('nk-backup.json'), false);
      });
    }
  });

  it('refused remove of stale lockReason during unlock marks storage damaged (removes nk-clean)', async () => {
    const fx = await makeFixture();
    let disabled = false;
    let failLockReasonRemove = false;
    const base = makeFetch(fx);
    const fetchImpl: typeof fetch = async (input, init) => {
      const url = String(input);
      if (disabled && url.endsWith('/identity/connect/token')) {
        return new Response(JSON.stringify({ message: 'This user has been disabled' }), {
          status: 400,
          headers: { 'content-type': 'application/json' },
        });
      }
      return base(input, init);
    };
    const opfs = createMockOpfs();
    const mock = createMockExt({
      origin: 'chrome',
      hooks: {
        onLocalRemove: (keys) => {
          const list = Array.isArray(keys) ? keys : [keys];
          if (failLockReasonRemove && list.includes('lockReason')) {
            failLockReasonRemove = false; // fail ONLY the unlock remove() itself, not buildSnapshot's retry
            throw new Error('QuotaExceededError: remove refused');
          }
        },
      },
    });

    await withMockNavigatorOpfs(opfs.root, async () => {
      const ctrl = createBackgroundController(mock.api, fetchImpl);
      await ctrl.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
      await ctrl.handleMessage({ type: 'lock' });

      // Disable -> refused -> lockReason='disabled' on disk.
      disabled = true;
      await ctrl.handleMessage({ type: 'unlock', masterPassword: TEST_PW, stayDuration: '4h' });
      assert.equal(opfs.files.has('nk-clean'), true, 'nk-clean should exist before refused remove');

      // Re-enable -> remove(LOCAL_LOCK_REASON) throws while set() succeeds.
      disabled = false;
      failLockReasonRemove = true;
      const opened = await ctrl.handleMessage({ type: 'unlock', masterPassword: TEST_PW, stayDuration: '4h' });
      assert.equal(opened.ok, true);
      assert.equal(opfs.files.has('nk-clean'), false, 'refused remove(LOCAL_LOCK_REASON) during unlock must call markDamaged()');
    });
  });

  it('lock, signOut, and resetLocal always return a definite answer even when session.get throws', async () => {
    const fx = await makeFixture();
    let throwSessionGet = false;
    const mock = createMockExt({
      origin: 'chrome',
      hooks: {
        onSessionGet: () => {
          if (throwSessionGet) throw new Error('session read boom');
        },
      },
    });

    await withMockNavigatorOpfs(createMockOpfs().root, async () => {
      const ctrl = createBackgroundController(mock.api, makeFetch(fx));
      await ctrl.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });

      throwSessionGet = true;
      const lockRes = await ctrl.handleMessage({ type: 'lock' });
      assert.equal(lockRes.ok, true, 'lock must return a definite ok answer when snapshot fails');
      assert.equal(lockRes.state?.screen, 'locked');

      const soRes = await ctrl.handleMessage({ type: 'signOut' });
      assert.equal(typeof soRes.ok, 'boolean', 'signOut must return a definite answer');
      assert.ok(soRes.state, 'signOut must include a state snapshot');

      throwSessionGet = false;
      await ctrl.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
      throwSessionGet = true;
      const resetRes = await ctrl.handleMessage({ type: 'resetLocal' });
      assert.equal(typeof resetRes.ok, 'boolean', 'resetLocal must return a definite answer');
      assert.ok(resetRes.state, 'resetLocal must include a state snapshot');
    });
  });

  it('clearSessionRaw retries remove and null-overwrite, and reports ok: false when session key stays', async () => {
    const fx = await makeFixture();

    // 1. clear fails once -> remove clears key -> signOut succeeds; lock removes non-save keys without clear.
    {
      let clearAttempts = 0;
      let removeAttempts = 0;
      const events: string[] = [];
      const mock = createMockExt({
        origin: 'chrome',
        hooks: {
          onSessionClear: () => {
            events.push('clear');
            if (++clearAttempts === 1) throw new Error('transient session clear error');
          },
          onSessionRemove: () => {
            events.push('remove');
            if (++removeAttempts === 1) throw new Error('transient session remove error');
          },
        },
      });
      await withMockNavigatorOpfs(createMockOpfs().root, async () => {
        const ctrl = createBackgroundController(mock.api, makeFetch(fx));
        await ctrl.handleMessage({
          type: 'connect',
          serverUrl: TEST_URL,
          email: TEST_EMAIL,
          masterPassword: TEST_PW,
          stayDuration: '4h',
        });
        events.length = 0;
        const lockR = await ctrl.handleMessage({ type: 'lock' });
        assert.equal(lockR.ok, true);
        assert.equal(mock.sessionData.has('userKeyB64'), false, 'session key must be gone after remove retry');
        assert.ok(!events.includes('clear') && events.filter((e) => e === 'remove').length >= 2, `lock expected remove retry without clear, got ${JSON.stringify(events)}`);

        await ctrl.handleMessage({ type: 'unlock', masterPassword: TEST_PW, stayDuration: '4h' });
        events.length = 0;
        const soR = await ctrl.handleMessage({ type: 'signOut' });
        assert.equal(soR.ok, true);
        assert.equal(mock.sessionData.has('userKeyB64'), false, 'session key must be gone after remove fallback');
        assert.ok(events.includes('clear') && events.includes('remove'), `signOut expected clear + remove, got ${JSON.stringify(events)}`);
      });
    }

    // 2. clear always fails, remove works -> lock, signOut, resetLocal, and lock timer all clear key.
    {
      const mock = createMockExt({
        origin: 'chrome',
        hooks: {
          onSessionClear: () => { throw new Error('session clear broken'); },
        },
      });
      await withMockNavigatorOpfs(createMockOpfs().root, async () => {
        const ctrl = createBackgroundController(mock.api, makeFetch(fx));
        await ctrl.handleMessage({ type: 'connect', serverUrl: TEST_URL, email: TEST_EMAIL, masterPassword: TEST_PW, stayDuration: '4h' });
        const lockR = await ctrl.handleMessage({ type: 'lock' });
        assert.equal(lockR.ok, true);
        assert.equal(mock.sessionData.has('userKeyB64'), false);

        await ctrl.handleMessage({ type: 'unlock', masterPassword: TEST_PW, stayDuration: '4h' });
        mock.sessionData.set('lockAt', Date.now() - 1000);
        await ctrl.handleAlarm('notchkey-autolock');
        assert.equal(mock.sessionData.has('userKeyB64'), false);

        await ctrl.handleMessage({ type: 'unlock', masterPassword: TEST_PW, stayDuration: '4h' });
        const soR = await ctrl.handleMessage({ type: 'signOut' });
        assert.equal(soR.ok, true);
        assert.equal(mock.sessionData.has('userKeyB64'), false);
        assert.equal(mock.localData.has(LOCAL_ACCOUNT), false);

        await ctrl.handleMessage({ type: 'connect', serverUrl: TEST_URL, email: TEST_EMAIL, masterPassword: TEST_PW, stayDuration: '4h' });
        const rsR = await ctrl.handleMessage({ type: 'resetLocal' });
        assert.equal(rsR.ok, true);
        assert.equal(mock.sessionData.has('userKeyB64'), false);
        assert.equal(mock.localData.has(LOCAL_ACCOUNT), false);
      });
    }

    // 3. clear, remove, and null-overwrite all fail -> lock, signOut, resetLocal report ok: false with plain message and still do the rest of the job.
    for (const action of ['lock', 'signOut', 'resetLocal', 'alarm'] as const) {
      let blockSession = false;
      const attempts: string[] = [];
      const mock = createMockExt({
        origin: 'chrome',
        hooks: {
          onSessionClear: () => {
            if (blockSession) {
              attempts.push('clear');
              throw new Error('clear boom');
            }
          },
          onSessionRemove: () => {
            if (blockSession) {
              attempts.push('remove');
              throw new Error('remove boom');
            }
          },
          onSessionSet: (items) => {
            if (blockSession && ('userKeyB64' in items || 'userKeyVersion' in items)) {
              attempts.push('set-null');
              throw new Error('set boom');
            }
          },
        },
      });
      await withMockNavigatorOpfs(createMockOpfs().root, async () => {
        const ctrl = createBackgroundController(mock.api, makeFetch(fx));
        await ctrl.handleMessage({ type: 'connect', serverUrl: TEST_URL, email: TEST_EMAIL, masterPassword: TEST_PW, stayDuration: '4h' });
        blockSession = true;

        if (action === 'alarm') {
          mock.sessionData.set('lockAt', Date.now() - 1000);
          await ctrl.handleAlarm('notchkey-autolock');
          assert.ok(!attempts.includes('clear') && attempts.includes('remove') && attempts.includes('set-null'), `alarm must try remove and set-null without clear: ${JSON.stringify(attempts)}`);
          assert.equal((mock.localData.get('lockReason') as { kind: string } | undefined)?.kind, 'timeout', 'alarm must still write timeout lock reason');
          assert.equal(mock.sessionData.has('userKeyB64'), true);
          return;
        }

        const res = await ctrl.handleMessage({ type: action });
        assert.equal(res.ok, false, `${action} must answer ok: false when session key remains`);
        if (!res.ok) {
          assert.match(res.error, /close the browser/i, `${action} must tell user to close the browser`);
          assert.notEqual(res.state?.screen, 'locked', `${action} must not return a false locked screen`);
          assert.notEqual(res.state?.screen, 'setup', `${action} must not return a false setup screen`);
        }
        if (action === 'lock') {
          assert.ok(!attempts.includes('clear') && attempts.includes('remove') && attempts.includes('set-null'), `${action} must try remove and set-null without clear: ${JSON.stringify(attempts)}`);
        } else {
          assert.ok(attempts.includes('clear') && attempts.includes('remove') && attempts.includes('set-null'), `${action} must try clear, remove, and set-null: ${JSON.stringify(attempts)}`);
        }
        if (action === 'lock') {
          assert.equal((mock.localData.get('lockReason') as { kind: string } | undefined)?.kind, 'manual', 'lock must still save lock reason');
        } else {
          assert.equal(mock.localData.has(LOCAL_ACCOUNT), false, `${action} must still delete saved account`);
        }
      });
    }
  });

  it('clearSessionRaw keeps/reschedules auto-lock alarm on failure, clears it on success, and suppresses locked notifications', async () => {
    const fx = await makeFixture();
    let blockSession = false;
    let alarmCleared = 0;
    const alarmCreates: Array<{ name: string; when?: number }> = [];
    let stateChangedMsgs = 0;
    const mock = createMockExt({
      origin: 'chrome',
      hooks: {
        onSessionClear: () => { if (blockSession) throw new Error('clear boom'); },
        onSessionRemove: () => { if (blockSession) throw new Error('remove boom'); },
        onSessionSet: (items) => {
          if (blockSession && ('userKeyB64' in items || 'userKeyVersion' in items)) {
            throw new Error('set boom');
          }
        },
      },
    });
    mock.api.alarms.clear = async () => { alarmCleared++; return true; };
    mock.api.alarms.create = (name, info) => {
      alarmCreates.push({ name, when: info.when });
    };
    mock.api.runtime.sendMessage = async (msg: unknown) => {
      if (msg && typeof msg === 'object' && (msg as { type?: string }).type === 'stateChanged') {
        stateChangedMsgs++;
      }
      return undefined as never;
    };

    await withMockNavigatorOpfs(createMockOpfs().root, async () => {
      const ctrl = createBackgroundController(mock.api, makeFetch(fx));
      await ctrl.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });

      // 1. Failure on lock: auto-lock alarm must NOT be cleared or replaced by a retry alarm.
      blockSession = true;
      alarmCleared = 0;
      alarmCreates.length = 0;
      const failedLock = await ctrl.handleMessage({ type: 'lock' });
      assert.equal(failedLock.ok, false);
      assert.equal(alarmCleared, 0, 'alarm must not be cleared when session key stays');
      assert.equal(alarmCreates.length, 0, 'must not schedule a retry alarm');

      // 2. Auto-lock alarm when session cannot be cleared: must NOT notifyStateChanged() or schedule a retry alarm.
      mock.sessionData.set('lockAt', Date.now() - 1000);
      stateChangedMsgs = 0;
      alarmCleared = 0;
      alarmCreates.length = 0;
      await ctrl.handleAlarm('notchkey-autolock');
      assert.equal(stateChangedMsgs, 0, 'failed auto-lock must not send stateChanged');
      assert.equal(alarmCleared, 0, 'failed auto-lock must keep alarm scheduled');
      assert.equal(alarmCreates.length, 0, 'failed auto-lock must not schedule a retry alarm');

      // 3. Recovery: next lock succeeds and clears the alarm.
      blockSession = false;
      alarmCleared = 0;
      const okLock = await ctrl.handleMessage({ type: 'lock' });
      assert.equal(okLock.ok, true);
      assert.ok(alarmCleared >= 1, 'successful lock must clear auto-lock alarm');
    });

    // 4. Late disabled and session_ended from deferredRefresh must NOT send stateChanged when clear fails.
    for (const errMode of ['disabled', 'ended'] as const) {
      let offline = false;
      let serverReply: 'disabled' | 'ended' | null = null;
      let releaseRefresh!: () => void;
      let refreshStarted!: () => void;
      const refreshGate = new Promise<void>((r) => { releaseRefresh = r; });
      const refreshHit = new Promise<void>((r) => { refreshStarted = r; });
      const base = makeFetch(fx, () => offline);
      const slowFetch: typeof fetch = async (input, init) => {
        const url = String(input);
        if (url.endsWith('/identity/connect/token') && serverReply) {
          refreshStarted();
          await refreshGate;
          if (serverReply === 'disabled') {
            return new Response(JSON.stringify({ message: 'This user has been disabled' }), {
              status: 400,
              headers: { 'content-type': 'application/json' },
            });
          }
          return new Response(JSON.stringify({ error: 'invalid_grant' }), {
            status: 400,
            headers: { 'content-type': 'application/json' },
          });
        }
        return base(input, init);
      };

      let block = false;
      let changedCount = 0;
      const m = createMockExt({
        origin: 'chrome',
        hooks: {
          onSessionClear: () => { if (block) throw new Error('clear boom'); },
          onSessionRemove: () => { if (block) throw new Error('remove boom'); },
          onSessionSet: (items) => {
            if (block && ('userKeyB64' in items || 'userKeyVersion' in items)) throw new Error('set boom');
          },
        },
      });
      m.api.runtime.sendMessage = async (msg: unknown) => {
        if (msg && typeof msg === 'object' && (msg as { type?: string }).type === 'stateChanged') {
          changedCount++;
        }
        return undefined as never;
      };

      await withMockNavigatorOpfs(createMockOpfs().root, async () => {
        const ctrl = createBackgroundController(m.api, slowFetch, { fastCheckMs: 30 });
        await ctrl.handleMessage({
          type: 'connect',
          serverUrl: TEST_URL,
          email: TEST_EMAIL,
          masterPassword: TEST_PW,
          stayDuration: '4h',
        });
        await ctrl.handleMessage({ type: 'lock' });

        serverReply = errMode;
        const unlocked = await ctrl.handleMessage({ type: 'unlock', masterPassword: TEST_PW, stayDuration: '4h' });
        assert.equal(unlocked.ok, true);
        await refreshHit;
        block = true;
        changedCount = 0;
        releaseRefresh();
        await new Promise((r) => setTimeout(r, 60));
        assert.equal(changedCount, 0, `late ${errMode} with stuck session key must not send stateChanged`);
      });
      void offline;
    }

    // 5. sync hitting SessionEndedError with stuck session key must NOT return errorCode: session_ended.
    {
      let block = false;
      let endedSync = false;
      const base = makeFetch(fx);
      const syncFetch: typeof fetch = async (input, init) => {
        const url = String(input);
        if (endedSync && url.endsWith('/api/sync')) {
          return new Response('{}', { status: 401, headers: { 'content-type': 'application/json' } });
        }
        if (endedSync && url.endsWith('/identity/connect/token')) {
          return new Response(JSON.stringify({ error: 'invalid_grant' }), {
            status: 400,
            headers: { 'content-type': 'application/json' },
          });
        }
        return base(input, init);
      };
      const m = createMockExt({
        origin: 'chrome',
        hooks: {
          onSessionClear: () => { if (block) throw new Error('clear boom'); },
          onSessionRemove: () => { if (block) throw new Error('remove boom'); },
          onSessionSet: (items) => {
            if (block && ('userKeyB64' in items || 'userKeyVersion' in items)) throw new Error('set boom');
          },
        },
      });
      await withMockNavigatorOpfs(createMockOpfs().root, async () => {
        const ctrl = createBackgroundController(m.api, syncFetch);
        await ctrl.handleMessage({
          type: 'connect',
          serverUrl: TEST_URL,
          email: TEST_EMAIL,
          masterPassword: TEST_PW,
          stayDuration: '4h',
        });
        endedSync = true;
        block = true;
        const sr = await ctrl.handleMessage({ type: 'sync' });
        assert.notEqual(sr.ok ? '' : sr.errorCode, 'session_ended', 'sync must not report session_ended lock when key stays');
      });
    }
  });

  it('expired time with stuck session key fails getState and sync honestly, and lock does not trust stale preCleared', async () => {
    const fx = await makeFixture();

    // 1. Expired time with stuck session key: getState and sync must report ok: false (never screen: locked), and alarm sends no stateChanged.
    {
      let block = false;
      let changedMsgs = 0;
      const mock = createMockExt({
        origin: 'chrome',
        hooks: {
          onSessionClear: () => { if (block) throw new Error('clear boom'); },
          onSessionRemove: () => { if (block) throw new Error('remove boom'); },
          onSessionSet: (items) => {
            if (block && ('userKeyB64' in items || 'userKeyVersion' in items)) throw new Error('set boom');
          },
        },
      });
      mock.api.runtime.sendMessage = async (msg: unknown) => {
        if (msg && typeof msg === 'object' && (msg as { type?: string }).type === 'stateChanged') {
          changedMsgs++;
        }
        return undefined as never;
      };
      await withMockNavigatorOpfs(createMockOpfs().root, async () => {
        const ctrl = createBackgroundController(mock.api, makeFetch(fx));
        await ctrl.handleMessage({
          type: 'connect',
          serverUrl: TEST_URL,
          email: TEST_EMAIL,
          masterPassword: TEST_PW,
          stayDuration: '4h',
        });
        mock.sessionData.set('lockAt', Date.now() - 1000);
        block = true;

        const st = await ctrl.handleMessage({ type: 'getState' });
        assert.equal(st.ok, false, 'expired getState with stuck key must return ok: false');
        if (!st.ok) {
          assert.match(st.error, /close the browser/i);
          assert.notEqual(st.state?.screen, 'locked');
          assert.equal((st.state?.items ?? []).length, 0);
        }

        const sr = await ctrl.handleMessage({ type: 'sync' });
        assert.equal(sr.ok, false, 'expired sync with stuck key must return ok: false');
        if (!sr.ok) {
          assert.match(sr.error, /close the browser/i);
          assert.notEqual(sr.state?.screen, 'locked');
          assert.equal((sr.state?.items ?? []).length, 0);
        }

        changedMsgs = 0;
        await ctrl.handleAlarm('notchkey-autolock');
        assert.equal(changedMsgs, 0, 'expired alarm with stuck key must not send stateChanged');
      });
    }

    // 2. Key written back between lock pre-clear and queued lockWithReasonInQueue must NOT trust stale preCleared.
    {
      let holdNextTheme = false;
      let releaseHold!: () => void;
      let holdActive!: () => void;
      const holdP = new Promise<void>((r) => { releaseHold = r; });
      const holdStarted = new Promise<void>((r) => { holdActive = r; });
      let block = false;

      const mock = createMockExt({
        origin: 'chrome',
        hooks: {
          onLocalSet: async (items) => {
            if (holdNextTheme && LOCAL_PREFS in items) {
              holdNextTheme = false;
              holdActive();
              await holdP;
            }
          },
          onSessionClear: () => { if (block) throw new Error('clear boom'); },
          onSessionRemove: () => { if (block) throw new Error('remove boom'); },
          onSessionSet: (items) => {
            if (block && ('userKeyB64' in items || 'userKeyVersion' in items)) throw new Error('set boom');
          },
        },
      });
      await withMockNavigatorOpfs(createMockOpfs().root, async () => {
        const ctrl = createBackgroundController(mock.api, makeFetch(fx));
        await ctrl.handleMessage({
          type: 'connect',
          serverUrl: TEST_URL,
          email: TEST_EMAIL,
          masterPassword: TEST_PW,
          stayDuration: '4h',
        });
        const savedKey = mock.sessionData.get('userKeyB64');
        const savedVer = mock.sessionData.get('userKeyVersion');

        holdNextTheme = true;
        const themeP = ctrl.handleMessage({ type: 'setTheme', theme: 'dark' });
        await holdStarted;

        // lock's pre-clear succeeds while themeP holds the queue.
        const lockP = ctrl.handleMessage({ type: 'lock' });
        await new Promise((r) => setTimeout(r, 20));
        assert.equal(mock.sessionData.has('userKeyB64'), false, 'pre-clear should have cleared key initially');

        // Another queued task writes the key back and session clear now fails.
        mock.sessionData.set('userKeyB64', savedKey);
        mock.sessionData.set('userKeyVersion', savedVer);
        block = true;
        releaseHold();

        const [, lockRes] = await Promise.all([themeP, lockP]);
        assert.equal(lockRes.ok, false, 'lock must not trust stale preCleared when queued clear fails');
        if (!lockRes.ok) {
          assert.match(lockRes.error, /close the browser/i);
          assert.notEqual(lockRes.state?.screen, 'locked');
        }
      });
    }
  });

  it('failed clear finishes the job, calls runtime.reload once without looping, preserves disabled, and handles unreadable local on expiry', async () => {
    const fx = await makeFixture();

    function makeReloadMock(opts: {
      isBlocked: () => boolean;
      blockReloadMark?: () => boolean;
      blockLocalRead?: () => boolean;
      onReload?: () => void;
      clearOnReload?: boolean;
      throwOnReload?: boolean;
      omitReload?: boolean;
    }) {
      const alarms = new Map<string, number>();
      const events: string[] = [];
      let reloads = 0;
      let changedMsgs = 0;
      const mock = createMockExt({
        origin: 'chrome',
        hooks: {
          onSessionClear: () => { if (opts.isBlocked()) throw new Error('clear boom'); },
          onSessionRemove: () => { if (opts.isBlocked()) throw new Error('remove boom'); },
          onSessionSet: (items) => {
            if (opts.isBlocked() && ('userKeyB64' in items || 'userKeyVersion' in items)) {
              throw new Error('set boom');
            }
          },
          onLocalSet: (items) => {
            if ('lockReason' in items) events.push(`lockReason:${(items.lockReason as { kind?: string })?.kind}`);
            if ('signingOut' in items) events.push('signingOut');
            if ('reloadAttempted' in items) {
              assert.deepEqual(Object.keys(items), ['reloadAttempted'], 'reload mark must not include vault data');
              events.push('reloadMark');
              if (opts.blockReloadMark?.()) throw new Error('disk full');
            }
          },
          onLocalClear: () => { events.push('localClear'); },
        },
      });
      const origLocalGet = mock.api.storage.local.get.bind(mock.api.storage.local);
      mock.api.storage.local.get = async (keys) => {
        if (opts.blockLocalRead?.()) throw new Error('local read boom');
        return origLocalGet(keys);
      };
      mock.api.alarms.create = (name, info) => {
        if (typeof info.when === 'number') alarms.set(name, info.when);
      };
      mock.api.alarms.clear = async (name) => alarms.delete(name);
      mock.api.runtime.sendMessage = async (msg: unknown) => {
        if (msg && typeof msg === 'object' && (msg as { type?: string }).type === 'stateChanged') {
          changedMsgs++;
        }
        return undefined as never;
      };
      if (!opts.omitReload) {
        (mock.api.runtime as { reload?: () => void }).reload = () => {
          reloads++;
          events.push('reload');
          if (opts.throwOnReload) throw new Error('reload boom');
          if (opts.clearOnReload) mock.sessionData.clear();
          opts.onReload?.();
        };
      }
      return {
        mock,
        alarms,
        events,
        getReloads: () => reloads,
        getChanged: () => changedMsgs,
        resetChanged: () => { changedMsgs = 0; },
      };
    }

    // 1. Failed manual lock: writes lockReason BEFORE reload, keeps original auto-lock alarm, reloads once, no second reload.
    {
      let block = false;
      const h = makeReloadMock({ isBlocked: () => block });
      await withMockNavigatorOpfs(createMockOpfs().root, async () => {
        const ctrl = createBackgroundController(h.mock.api, makeFetch(fx));
        await ctrl.handleMessage({
          type: 'connect',
          serverUrl: TEST_URL,
          email: TEST_EMAIL,
          masterPassword: TEST_PW,
          stayDuration: '4h',
        });
        const origWhen = h.alarms.get('notchkey-autolock');
        assert.ok(typeof origWhen === 'number' && origWhen > Date.now() + 3 * 3600_000);
        const origAcct = h.mock.localData.get(LOCAL_ACCOUNT);

        h.events.length = 0;
        block = true;
        const r1 = await ctrl.handleMessage({ type: 'lock' });
        assert.equal(r1.ok, false);
        assert.equal(h.getReloads(), 1, 'lock must call runtime.reload() once when key stays');
        assert.equal(h.alarms.size, 1, 'ALARM_AUTOLOCK must be the only alarm (no retry alarm)');
        assert.equal(h.alarms.get('notchkey-autolock'), origWhen, 'original auto-lock alarm must stay intact');
        const reasonIdx = h.events.indexOf('lockReason:manual');
        const reloadIdx = h.events.indexOf('reload');
        assert.ok(reasonIdx >= 0 && reloadIdx > reasonIdx, `lockReason must be saved before reload: ${h.events.join(',')}`);
        assert.equal(h.events.includes('reloadMark'), true, 'reload mark must be written separately before reload');
        assert.deepEqual(h.mock.localData.get(LOCAL_ACCOUNT), origAcct, 'reload mark must not touch account');

        // Reload didn't help (key still present) -> second attempt after restart must NOT reload again.
        const c2 = createBackgroundController(h.mock.api, makeFetch(fx));
        const r2 = await c2.handleMessage({ type: 'lock' });
        assert.equal(r2.ok, false);
        assert.match((r2 as { error: string }).error, /close the browser/i);
        assert.equal(h.getReloads(), 1, 'must not reload a second time in the same browser session');
      });
    }

    // 2. Failed timer (handleAlarm) -> writes timeout reason, reloads once, no second reload.
    {
      let block = false;
      const h = makeReloadMock({ isBlocked: () => block });
      await withMockNavigatorOpfs(createMockOpfs().root, async () => {
        const ctrl = createBackgroundController(h.mock.api, makeFetch(fx));
        await ctrl.handleMessage({
          type: 'connect',
          serverUrl: TEST_URL,
          email: TEST_EMAIL,
          masterPassword: TEST_PW,
          stayDuration: '4h',
        });
        h.events.length = 0;
        block = true;
        h.mock.sessionData.set('lockAt', Date.now() - 1000);
        await ctrl.handleAlarm('notchkey-autolock');
        assert.equal(h.getReloads(), 1, 'expired alarm must reload once when key stays');
        assert.equal((h.mock.localData.get('lockReason') as { kind?: string })?.kind, 'timeout');
        assert.equal(h.getChanged(), 0);
        await ctrl.handleAlarm('notchkey-autolock');
        assert.equal(h.getReloads(), 1, 'expired alarm must not reload a second time');
      });
    }

    // 3. Failed disabled lock -> writes disabled reason, reloads once; subsequent manual lock does NOT replace disabled with manual.
    {
      let block = false;
      let disabled = false;
      const base = makeFetch(fx);
      const fetchImpl: typeof fetch = async (input, init) => {
        const url = String(input);
        if (disabled && url.endsWith('/api/sync')) {
          return new Response('{}', { status: 401, headers: { 'content-type': 'application/json' } });
        }
        if (disabled && url.endsWith('/identity/connect/token')) {
          return new Response(JSON.stringify({ message: 'This user has been disabled' }), {
            status: 400,
            headers: { 'content-type': 'application/json' },
          });
        }
        return base(input, init);
      };
      const h = makeReloadMock({ isBlocked: () => block });
      await withMockNavigatorOpfs(createMockOpfs().root, async () => {
        const ctrl = createBackgroundController(h.mock.api, fetchImpl);
        await ctrl.handleMessage({
          type: 'connect',
          serverUrl: TEST_URL,
          email: TEST_EMAIL,
          masterPassword: TEST_PW,
          stayDuration: '4h',
        });
        disabled = true;
        block = true;
        await ctrl.handleMessage({ type: 'sync' });
        assert.equal(h.getReloads(), 1, 'disabled lock must reload once when key stays');
        assert.equal((h.mock.localData.get('lockReason') as { kind?: string })?.kind, 'disabled');

        // Manual lock while vault never opened in between must preserve disabled and not reload again.
        await ctrl.handleMessage({ type: 'lock' });
        assert.equal(h.getReloads(), 1, 'must not reload twice after disabled lock');
        assert.equal((h.mock.localData.get('lockReason') as { kind?: string })?.kind, 'disabled', 'manual lock must not overwrite disabled');
        await ctrl.handleMessage({ type: 'getState' });
        assert.equal((h.mock.localData.get('lockReason') as { kind?: string })?.kind, 'disabled', 'getState must not remove disabled while stuck');
        block = false;
        const st = await ctrl.handleMessage({ type: 'lock' });
        assert.equal(st.ok, true);
        assert.equal(st.state?.lockReason?.kind, 'disabled', 'disabled must survive until vault actually opens');
      });
    }

    // 4. Failed signOut and resetLocal -> erase account BEFORE reload, reload once, no second reload; new account after reload is untouched.
    for (const act of ['signOut', 'resetLocal'] as const) {
      let block = false;
      const h = makeReloadMock({ isBlocked: () => block, clearOnReload: false });
      await withMockNavigatorOpfs(createMockOpfs().root, async () => {
        const ctrl = createBackgroundController(h.mock.api, makeFetch(fx));
        await ctrl.handleMessage({
          type: 'connect',
          serverUrl: TEST_URL,
          email: TEST_EMAIL,
          masterPassword: TEST_PW,
          stayDuration: '4h',
        });
        h.events.length = 0;
        block = true;
        const r1 = await ctrl.handleMessage({ type: act });
        assert.equal(r1.ok, false);
        assert.equal(h.getReloads(), 1, `${act}: must call runtime.reload() once when key stays`);
        assert.equal(h.mock.localData.has(LOCAL_ACCOUNT), false, `${act}: account must be erased before reload`);
        assert.ok(h.events.indexOf('localClear') < h.events.indexOf('reload'), `${act}: clear must finish before reload`);

        // Second attempt must not reload again.
        const r2 = await ctrl.handleMessage({ type: act });
        assert.equal(r2.ok, false);
        assert.equal(h.getReloads(), 1, `${act}: must not reload twice`);
        assert.equal(h.alarms.size, 1, `${act}: no retry alarm may be scheduled`);

        // Recover, sign in to a new account, and fire the old auto-lock alarm before end time -> new account stays untouched.
        block = false;
        const c2 = createBackgroundController(h.mock.api, makeFetch(fx));
        h.mock.sessionData.clear();
        const conn = await c2.handleMessage({
          type: 'connect',
          serverUrl: TEST_URL,
          email: TEST_EMAIL,
          masterPassword: TEST_PW,
          stayDuration: '4h',
        });
        assert.equal(conn.ok, true);
        await c2.handleAlarm('notchkey-autolock');
        const st = await c2.handleMessage({ type: 'getState' });
        assert.ok(
          st.state?.screen === 'unlocked' || st.state?.screen === 'syncing',
          `${act}: new account must never be touched by old failure, got ${st.state?.screen}`,
        );
        assert.equal(h.mock.sessionData.has('userKeyB64'), true);
        assert.equal(h.mock.localData.has(LOCAL_ACCOUNT), true);
      });
    }

    // 5. Mark write failure, missing reload, and throwing reload all skip/handle reload and return honest error.
    for (const mode of ['markFail', 'omitReload', 'throwOnReload'] as const) {
      let block = false;
      const h = makeReloadMock({
        isBlocked: () => block,
        blockReloadMark: () => mode === 'markFail',
        omitReload: mode === 'omitReload',
        throwOnReload: mode === 'throwOnReload',
      });
      await withMockNavigatorOpfs(createMockOpfs().root, async () => {
        const ctrl = createBackgroundController(h.mock.api, makeFetch(fx));
        await ctrl.handleMessage({
          type: 'connect',
          serverUrl: TEST_URL,
          email: TEST_EMAIL,
          masterPassword: TEST_PW,
          stayDuration: '4h',
        });
        block = true;
        const r = await ctrl.handleMessage({ type: 'lock' });
        assert.equal(r.ok, false, `${mode}: must return ok: false`);
        assert.match((r as { error: string }).error, /close the browser/i);
        if (mode === 'markFail') {
          assert.equal(h.getReloads(), 0, 'must not reload if reload mark cannot be written');
        }
      });
    }

    // 6. Local storage unreadable when auto-lock alarm fires -> still locks and clears session key.
    {
      let blockLocalRead = false;
      const h = makeReloadMock({ isBlocked: () => false, blockLocalRead: () => blockLocalRead });
      await withMockNavigatorOpfs(createMockOpfs().root, async () => {
        const ctrl = createBackgroundController(h.mock.api, makeFetch(fx));
        await ctrl.handleMessage({
          type: 'connect',
          serverUrl: TEST_URL,
          email: TEST_EMAIL,
          masterPassword: TEST_PW,
          stayDuration: '4h',
        });
        h.mock.sessionData.set('lockAt', Date.now() - 1000);
        blockLocalRead = true;
        await ctrl.handleAlarm('notchkey-autolock');
        assert.equal(h.mock.sessionData.has('userKeyB64'), false, 'alarm must still clear session key when local storage is unreadable');
        assert.equal(h.getChanged(), 1, 'alarm must notify popup when session key was cleared');
      });
    }
  });

  it('re-enabled account with refused lockReason removal at unlock (normal disk or post-recovery) locks as manual and opens offline', async () => {
    for (const origin of ['firefox', 'chrome'] as const) {
      for (const mode of ['normal-disk', 'after-unsaved-forgotten'] as const) {
        const fx = await makeFixture();
        let disabled = false;
        let offline = false;
        let failRemoveOnce = false;
        let failRemoveUntilRead = false;
        const base = makeFetch(fx);
        const fetchImpl: typeof fetch = async (input, init) => {
          if (offline) throw new TypeError('Failed to fetch');
          const url = String(input);
          if (disabled && url.endsWith('/identity/connect/token')) {
            return new Response(JSON.stringify({ message: 'This user has been disabled' }), {
              status: 400,
              headers: { 'content-type': 'application/json' },
            });
          }
          return base(input, init);
        };
        const mock = createMockExt({
          origin,
          hooks: {
            onLocalRemove: (keys) => {
              const list = Array.isArray(keys) ? keys : [keys];
              if (!list.includes('lockReason')) return;
              if (failRemoveOnce) {
                failRemoveOnce = false;
                throw new Error('transient remove failure');
              }
              if (failRemoveUntilRead) throw new Error('disk remove blocked');
            },
          },
        });
        await withMockNavigatorOpfs(createMockOpfs().root, async () => {
          const ctrl = createBackgroundController(mock.api, fetchImpl);
          await ctrl.handleMessage({
            type: 'connect',
            serverUrl: TEST_URL,
            email: TEST_EMAIL,
            masterPassword: TEST_PW,
            stayDuration: '4h',
          });
          await ctrl.handleMessage({ type: 'sync' });
          await ctrl.handleMessage({ type: 'lock' });

          // Account disabled -> lockReason 'disabled' written to disk.
          disabled = true;
          const ref = await ctrl.handleMessage({ type: 'unlock', masterPassword: TEST_PW, stayDuration: '4h' });
          assert.equal(ref.ok, false);
          assert.equal((mock.localData.get('lockReason') as { kind?: string })?.kind, 'disabled');

          // Re-enable account; lockReason removal fails at unlock (no unsaved record left).
          disabled = false;
          if (mode === 'normal-disk') {
            failRemoveOnce = true;
            const opened = await ctrl.handleMessage({ type: 'unlock', masterPassword: TEST_PW, stayDuration: '4h' });
            assert.equal(opened.ok, true);
          } else {
            failRemoveUntilRead = true;
            const opened = await ctrl.handleMessage({ type: 'unlock', masterPassword: TEST_PW, stayDuration: '4h' });
            assert.equal(opened.ok, true);
            await ctrl.handleMessage({ type: 'getState' });
            assert.equal(mock.sessionData.has('unsaved'), false, 'unsaved record should be forgotten after local.set succeeded');
            assert.equal((mock.localData.get('lockReason') as { kind?: string })?.kind, 'disabled');
            failRemoveUntilRead = false;
          }

          // Next read removes the stale disabled reason; manual Lock writes manual.
          await ctrl.handleMessage({ type: 'getState' });
          assert.equal(mock.localData.has('lockReason'), false, `${origin}/${mode}: open read must remove stale disabled`);
          const locked = await ctrl.handleMessage({ type: 'lock' });
          assert.equal(locked.ok, true);
          assert.equal(locked.state?.lockReason?.kind, 'manual', `${origin}/${mode}: manual Lock must save manual`);

          // Restart browser and unlock offline -> never disabled again, opens offline.
          mock.sessionData.clear();
          const c2 = createBackgroundController(mock.api, fetchImpl);
          const afterRestart = await c2.handleMessage({ type: 'getState' });
          assert.equal(
            afterRestart.state?.lockReason?.kind,
            origin === 'firefox' ? 'manual' : 'restart',
            `${origin}/${mode}: restart must not restore disabled`,
          );
          offline = true;
          const off = await c2.handleMessage({ type: 'unlock', masterPassword: TEST_PW, stayDuration: '4h' });
          assert.equal(off.ok, true, `${origin}/${mode}: re-enabled account must unlock offline`);
          assert.equal(off.state?.screen, 'unlocked');
        });
      }
    }
  });

  it('recordGen write failure and cooldown keep saves working, remove nk-clean, and never recreate it until repair', async () => {
    const fx = await makeFixture();
    let failGenWrite = false;
    let failCleanRemoveOnce = false;
    const opfs = createMockOpfs({
      onWrite: async (name) => {
        if (failGenWrite && name === 'nk-gen') {
          throw Object.assign(new Error('disk full'), { name: 'QuotaExceededError' });
        }
      },
      onRemove: async (name) => {
        if (failCleanRemoveOnce && name === 'nk-clean') {
          failCleanRemoveOnce = false;
          throw new Error('transient remove error');
        }
      },
    });
    const mock = createMockExt({ origin: 'chrome' });
    await withMockNavigatorOpfs(opfs.root, async () => {
      const ctrl = createBackgroundController(mock.api, makeFetch(fx));
      await ctrl.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
      assert.equal(opfs.files.has('nk-clean'), true);

      // 1. nk-gen write fails and nk-clean removal fails once -> save still succeeds, suspect kept.
      failGenWrite = true;
      failCleanRemoveOnce = true;
      const w1 = await ctrl.handleMessage({ type: 'setTheme', theme: 'dark' });
      assert.equal(w1.ok, true, 'saveLocal must not refuse saves after OPFS nk-gen error');
      assert.equal(opfs.files.has('nk-clean'), true, 'nk-clean stayed after transient remove failure');

      // 2. Cooldown skip on immediate next write -> retries removing nk-clean and still saves.
      failGenWrite = false;
      const w2 = await ctrl.handleMessage({ type: 'setTheme', theme: 'light' });
      assert.equal(w2.ok, true, 'saveLocal must still succeed during OPFS write cooldown');
      assert.equal(opfs.files.has('nk-clean'), false, 'cooldown skip must retry removing nk-clean');

      // 3. Wait past the 1 s cooldown; next nk-gen write succeeds, must NOT recreate nk-clean.
      await new Promise((r) => setTimeout(r, 1100));
      const w3 = await ctrl.handleMessage({ type: 'setTheme', theme: 'dark' });
      assert.equal(w3.ok, true);
      assert.equal(opfs.files.has('nk-clean'), false, 'recordGen must not recreate nk-clean while suspect');

      // 4. Stopped background part in between (new controller sharing OPFS + local, fresh session) heals before first write.
      mock.sessionData.clear();
      const c2 = createBackgroundController(mock.api, makeFetch(fx));
      await c2.handleMessage({ type: 'getState' });
      const clearsBefore = mock.calls.clear;
      const w4 = await c2.handleMessage({ type: 'setTheme', theme: 'light' });
      assert.equal(w4.ok, true);
      assert.equal(mock.calls.clear, clearsBefore + 1, 'next start must repair before first write');
      assert.equal(opfs.files.has('nk-clean'), true, 'completed repair must recreate nk-clean');
    });
  });

  it('recordGen failure followed directly by restart heals on first write without extra writes', async () => {
    const fx = await makeFixture();
    let failGenWrite = false;
    const opfs = createMockOpfs({
      onWrite: async (name) => {
        if (failGenWrite && name === 'nk-gen') {
          throw Object.assign(new Error('disk full'), { name: 'QuotaExceededError' });
        }
      },
    });
    const mock = createMockExt({ origin: 'chrome' });
    await withMockNavigatorOpfs(opfs.root, async () => {
      const ctrl = createBackgroundController(mock.api, makeFetch(fx));
      await ctrl.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
      failGenWrite = true;
      const wr = await ctrl.handleMessage({ type: 'setTheme', theme: 'dark' });
      assert.equal(wr.ok, true);
      assert.equal(opfs.files.has('nk-clean'), false, 'nk-gen failure must remove nk-clean immediately');

      // Restart with free space: first write heals storage.local via clear().
      failGenWrite = false;
      mock.sessionData.clear();
      const c2 = createBackgroundController(mock.api, makeFetch(fx));
      await c2.handleMessage({ type: 'getState' });
      const clearsBefore = mock.calls.clear;
      const after = await c2.handleMessage({ type: 'setTheme', theme: 'light' });
      assert.equal(after.ok, true);
      assert.equal(mock.calls.clear, clearsBefore + 1);
      assert.equal(opfs.files.has('nk-clean'), true);
    });
  });

  it('markClean write error and cooldown remove nk-clean without marking damaged; completed markClean clears suspect', async () => {
    let failGenWrite = false;
    let failCleanRemoveOnce = false;
    const opfs = createMockOpfs({
      onWrite: async (name) => {
        if (failGenWrite && (name === 'nk-gen' || name === 'nk-clean')) {
          throw Object.assign(new Error('disk full'), { name: 'QuotaExceededError' });
        }
      },
      onRemove: async (name) => {
        if (failCleanRemoveOnce && name === 'nk-clean') {
          failCleanRemoveOnce = false;
          throw new Error('transient remove error');
        }
      },
    });
    const { createStorageHealer } = await import('../src/background/storage-heal.js');
    const mock = createMockExt({ origin: 'chrome' });
    await withMockNavigatorOpfs(opfs.root, async () => {
      const healer = createStorageHealer(mock.api);
      await healer.markClean(1);
      assert.equal(opfs.files.has('nk-clean'), true);

      // 1. markClean write error removes nk-clean, leaves damaged=false, and triggers cooldown.
      failGenWrite = true;
      await healer.markClean(2);
      assert.equal(healer.isDamaged(), false, 'markClean write error must not mark session damaged');
      assert.equal(opfs.files.has('nk-clean'), false, 'markClean write error must remove nk-clean');

      // 2. markClean skipped by cooldown retries removing nk-clean if it was still present, leaves damaged=false.
      opfs.files.set('nk-clean', '1');
      failGenWrite = false;
      failCleanRemoveOnce = true;
      await healer.markClean(3);
      assert.equal(healer.isDamaged(), false);
      assert.equal(opfs.files.has('nk-clean'), true, 'transient remove error keeps nk-clean until retry');
      await healer.markClean(4);
      assert.equal(healer.isDamaged(), false);
      assert.equal(opfs.files.has('nk-clean'), false, 'cooldown skip in markClean must retry removing nk-clean');

      // 3. After cooldown, recordGen succeeds without recreating nk-clean while suspect is set.
      await new Promise((r) => setTimeout(r, 1100));
      await healer.recordGen(5);
      assert.equal(opfs.files.get('nk-gen'), '5');
      assert.equal(opfs.files.has('nk-clean'), false, 'recordGen must not recreate nk-clean after markClean failure');

      // 4. Completed markClean clears suspect and recreates nk-clean; subsequent recordGen keeps it clean.
      await healer.markClean(6);
      assert.equal(healer.isDamaged(), false);
      assert.equal(opfs.files.has('nk-clean'), true, 'completed markClean must recreate nk-clean');
      opfs.files.delete('nk-clean');
      await healer.recordGen(7);
      assert.equal(opfs.files.has('nk-clean'), true, 'suspect must be cleared after completed markClean');
    });
  });

  it('recordGen timeout stops touching OPFS for the rest of the session (does not attempt removeEntry)', { timeout: 10000 }, async () => {
    let opsAfterTimeout = 0;
    let blockGen = false;
    let timedOut = false;
    const opfs = createMockOpfs({
      onWrite: async (name) => {
        if (blockGen && name === 'nk-gen') {
          await new Promise<void>(() => {});
        }
      },
      onRemove: async () => {
        if (timedOut) opsAfterTimeout++;
      },
      onGetFileHandle: async () => {
        if (timedOut) opsAfterTimeout++;
      },
    });
    const { createStorageHealer } = await import('../src/background/storage-heal.js');
    const mock = createMockExt({ origin: 'chrome' });
    await withMockNavigatorOpfs(opfs.root, async () => {
      const healer = createStorageHealer(mock.api);
      await healer.markClean(1);
      assert.equal(opfs.files.has('nk-clean'), true);
      blockGen = true;
      await healer.recordGen(2);
      timedOut = true;
      await healer.recordGen(3);
      await healer.markClean(4);
      assert.equal(opsAfterTimeout, 0, 'no OPFS calls may run after an OPFS timeout in the same session');
      assert.equal(opfs.files.has('nk-clean'), true, 'timeout must not touch OPFS to remove nk-clean');
    });
  });

  it('announces stateChanged once after storing lock, expiry, signOut, and resetLocal without vault data or loops', async () => {
    const fx = await makeFixture();
    let blockSession = false;
    const notifications: Array<{ keys: string[]; lockReasonAtNotify: unknown; accountAtNotify: unknown }> = [];
    const mock = createMockExt({
      origin: 'chrome',
      hooks: {
        onSessionClear: () => { if (blockSession) throw new Error('clear boom'); },
        onSessionRemove: () => { if (blockSession) throw new Error('remove boom'); },
        onSessionSet: (items) => {
          if (blockSession && ('userKeyB64' in items || 'userKeyVersion' in items)) {
            throw new Error('set boom');
          }
        },
      },
    });
    mock.api.runtime.sendMessage = async (msg: unknown) => {
      if (msg && typeof msg === 'object' && (msg as { type?: string }).type === 'stateChanged') {
        notifications.push({
          keys: Object.keys(msg as Record<string, unknown>),
          lockReasonAtNotify: mock.localData.get('lockReason'),
          accountAtNotify: mock.localData.get('account'),
        });
      }
      return undefined as never;
    };

    await withMockNavigatorOpfs(createMockOpfs().root, async () => {
      const ctrl = createBackgroundController(mock.api, makeFetch(fx));
      const conn = await ctrl.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
      assert.equal(conn.ok, true);

      // 1. Manual lock announces once after storing lockReason, with no vault data and no loop on getState.
      notifications.length = 0;
      const locked = await ctrl.handleMessage({ type: 'lock' });
      assert.equal(locked.ok, true);
      assert.equal(notifications.length, 1, 'manual lock must announce stateChanged once');
      assert.deepEqual(notifications[0]?.keys, ['type'], 'stateChanged must carry no vault data');
      assert.equal(
        (notifications[0]?.lockReasonAtNotify as { kind?: string } | undefined)?.kind,
        'manual',
        'lockReason must be stored before stateChanged is sent',
      );
      await ctrl.handleMessage({ type: 'getState' });
      assert.equal(notifications.length, 1, 'follow-up getState must not loop stateChanged');

      // 2. Expiry discovered by getState announces once after storing lockReason, no loop.
      const u1 = await ctrl.handleMessage({
        type: 'unlock',
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
      assert.equal(u1.ok, true);
      mock.sessionData.set('lockAt', Date.now() - 1000);
      notifications.length = 0;
      const stExp = await ctrl.handleMessage({ type: 'getState' });
      assert.equal(stExp.ok, true);
      if (stExp.ok) assert.equal(stExp.state.screen, 'locked');
      assert.equal(notifications.length, 1, 'expiry found by getState must announce stateChanged once');
      assert.equal(
        (notifications[0]?.lockReasonAtNotify as { kind?: string } | undefined)?.kind,
        'timeout',
      );
      await ctrl.handleMessage({ type: 'getState' });
      assert.equal(notifications.length, 1, 'second getState after expiry must not re-announce');

      // 3. Expiry via alarm announces exactly once (not twice).
      const u2 = await ctrl.handleMessage({
        type: 'unlock',
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
      assert.equal(u2.ok, true);
      mock.sessionData.set('lockAt', Date.now() - 1000);
      notifications.length = 0;
      await ctrl.handleAlarm('notchkey-autolock');
      assert.equal(notifications.length, 1, 'alarm expiry must announce stateChanged exactly once');

      // 4. signOut announces once after clearing account; refused session clear does not announce.
      const u3 = await ctrl.handleMessage({
        type: 'unlock',
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
      assert.equal(u3.ok, true);
      blockSession = true;
      notifications.length = 0;
      const stuckSignOut = await ctrl.handleMessage({ type: 'signOut' });
      assert.equal(stuckSignOut.ok, false);
      assert.equal(notifications.length, 0, 'stuck signOut must not announce stateChanged');

      blockSession = false;
      notifications.length = 0;
      const okSignOut = await ctrl.handleMessage({ type: 'signOut' });
      assert.equal(okSignOut.ok, true);
      assert.equal(notifications.length, 1, 'signOut must announce stateChanged once');
      assert.equal(notifications[0]?.accountAtNotify, undefined, 'account must be cleared before stateChanged');

      // 5. resetLocal announces once after clearing account.
      const conn2 = await ctrl.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
      assert.equal(conn2.ok, true);
      notifications.length = 0;
      const okReset = await ctrl.handleMessage({ type: 'resetLocal' });
      assert.equal(okReset.ok, true);
      assert.equal(notifications.length, 1, 'resetLocal must announce stateChanged once');
      assert.equal(notifications[0]?.accountAtNotify, undefined, 'account must be cleared before stateChanged');
    });
  });

  it('proves getState after failed-backup signOut has an empty clear->set gap, restores signingOut, and never loops stateChanged', async () => {
    const fx = await makeFixture();
    let failBackupDelete = false;
    let armPauseOnClear = false;
    let pauseNextSet = false;
    let releaseSet!: () => void;
    let keysDuringGap: string[] | null = null;
    let stateChangedCount = 0;

    const opfs = createMockOpfs({
      onRemove: async (name) => {
        if (failBackupDelete && name === 'nk-backup.json') {
          throw new Error('injected delete failure');
        }
      },
    });
    const mock = createMockExt({
      origin: 'chrome',
      hooks: {
        onLocalClear: () => {
          if (armPauseOnClear) {
            armPauseOnClear = false;
            pauseNextSet = true;
          }
        },
        onLocalSet: async () => {
          if (pauseNextSet) {
            pauseNextSet = false;
            keysDuringGap = [...mock.localData.keys()];
            await new Promise<void>((r) => { releaseSet = r; });
          }
        },
      },
    });
    mock.api.runtime.sendMessage = async (msg: unknown) => {
      if (msg && typeof msg === 'object' && (msg as { type?: string }).type === 'stateChanged') {
        stateChangedCount++;
      }
      return undefined as never;
    };

    await withMockNavigatorOpfs(opfs.root, async () => {
      const ctrl = createBackgroundController(mock.api, makeFetch(fx));
      const conn = await ctrl.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
      assert.equal(conn.ok, true);

      // Put a backup file that can never be deleted, then sign out.
      opfs.files.set('nk-backup.json', JSON.stringify({ v: 1, gen: 1, data: {} }));
      failBackupDelete = true;
      stateChangedCount = 0;
      const so = await ctrl.handleMessage({ type: 'signOut' });
      assert.equal(so.ok, false);
      assert.equal(stateChangedCount, 1, 'signOut announces stateChanged once');
      assert.equal(mock.localData.get('signingOut'), true);

      // Simulate the popup's follow-up getState triggered by stateChanged, pausing between clear() and set().
      armPauseOnClear = true;
      const getStateP = ctrl.handleMessage({ type: 'getState' });
      const deadline = Date.now() + 2000;
      while (keysDuringGap === null && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 5));
      }
      assert.deepEqual(keysDuringGap, [], 'storage.local is empty between eraseAccount clear() and set()');

      // Release set(): signingOut is restored, account/syncCache stay gone, and stateChanged does NOT loop.
      releaseSet();
      const st = await getStateP;
      assert.equal(st.ok, true);
      if (st.ok) assert.equal(Boolean(st.state.signOutNote), true);
      assert.equal(mock.localData.get('account'), undefined);
      assert.equal(mock.localData.get('syncCache'), undefined);
      assert.equal(mock.localData.get('signingOut'), true);
      assert.equal(stateChangedCount, 1, 'follow-up getState with undeletable backup must not loop stateChanged');
    });
  });

  for (const action of ['signOut', 'resetLocal'] as const) {
    it(`kill right after storage wipe during ${action} with leftover backup never restores account and finishes sign-out`, async () => {
      const fx = await makeFixture();
      let blockDelete = true;
      let killed = false;
      let notifyKilled!: () => void;
      const killedPromise = new Promise<void>((r) => {
        notifyKilled = r;
      });
      const opfs = createMockOpfs({
        onRemove: (name) => {
          if (blockDelete && name === 'nk-backup.json') throw new Error('busy');
        },
      });
      let snapshotAfterWipe: Map<string, unknown> | null = null;
      const mock = createMockExt({
        origin: 'chrome',
        hooks: {
          onLocalClear: () => {
            if (!killed) {
              killed = true;
              snapshotAfterWipe = new Map();
              notifyKilled();
            }
          },
          onLocalRemove: (keys) => {
            if (!killed) {
              const list = Array.isArray(keys) ? keys : [keys];
              if (list.includes(LOCAL_ACCOUNT)) {
                killed = true;
                snapshotAfterWipe = new Map(mock.localData);
                for (const k of list) snapshotAfterWipe.delete(k);
                notifyKilled();
              }
            }
          },
          onLocalGet: () => (killed ? new Promise<void>(() => {}) : undefined),
          onLocalSet: () => (killed ? new Promise<void>(() => {}) : undefined),
          onSessionClear: () => (killed ? new Promise<void>(() => {}) : undefined),
          onSessionSet: () => (killed ? new Promise<void>(() => {}) : undefined),
        },
      });

      await withMockNavigatorOpfs(opfs.root, async () => {
        const ctrl1 = createBackgroundController(mock.api, makeFetch(fx));
        await ctrl1.handleMessage({
          type: 'connect',
          serverUrl: TEST_URL,
          email: TEST_EMAIL,
          masterPassword: TEST_PW,
          stayDuration: '4h',
        });
        opfs.files.set('nk-backup.json', makeEnvelope(Object.fromEntries(mock.localData), { gen: 1, epoch: 1 }));

        void ctrl1.handleMessage({ type: action });
        await killedPromise;
        assert.ok(snapshotAfterWipe, `${action}: expected storage wipe to run`);

        blockDelete = false;
        const mockAfterKill = createMockExt({ origin: 'chrome' });
        for (const [k, v] of snapshotAfterWipe) {
          mockAfterKill.localData.set(k, structuredClone(v));
        }

        const ctrl2 = createBackgroundController(mockAfterKill.api, makeFetch(fx));
        const st2 = await ctrl2.handleMessage({ type: 'getState' });
        assert.equal(
          mockAfterKill.localData.has(LOCAL_ACCOUNT),
          false,
          `${action}: signed-out account must not come back from backup after kill`,
        );
        assert.equal(
          st2.state?.screen,
          'setup',
          `${action}: sign-out must finish to setup on fresh start after kill`,
        );
        assert.equal(
          opfs.files.has('nk-backup.json'),
          false,
          `${action}: leftover backup must be deleted when sign-out finishes`,
        );
        assert.equal(
          opfs.files.has('nk-signing-out'),
          false,
          `${action}: nk-signing-out must be removed once backup is gone and epoch is saved`,
        );
      });
    });
  }

  it('nk-signing-out handles kills before mark, between mark and clear, after set, and while removing mark', async () => {
    const fx = await makeFixture();
    for (const action of ['signOut', 'resetLocal'] as const) {
      // (a) Kill before nk-signing-out is written (LOCAL_SIGNING_OUT is already on disk)
      {
        const opfs = createMockOpfs();
        const mock = createMockExt({ origin: 'chrome' });
        await withMockNavigatorOpfs(opfs.root, async () => {
          const ctrl1 = createBackgroundController(mock.api, makeFetch(fx));
          await ctrl1.handleMessage({ type: 'connect', serverUrl: TEST_URL, email: TEST_EMAIL, masterPassword: TEST_PW, stayDuration: '4h' });
          const snap = Object.fromEntries(mock.localData);
          opfs.files.set('nk-backup.json', makeEnvelope(snap, { gen: 1, epoch: 1 }));
          // Simulate state right after writeSigningOutMark(2) and failed clearBackupsChecked(), before markSigningOut(2)
          mock.localData.set(LOCAL_SIGNING_OUT, true);
          mock.localData.set(LOCAL_EPOCH, 2);
          mock.sessionData.clear();
          const ctrl2 = createBackgroundController(mock.api, makeFetch(fx));
          const st2 = await ctrl2.handleMessage({ type: 'getState' });
          assert.equal(mock.localData.has(LOCAL_ACCOUNT), false, `${action} kill-before-mark: account must not remain`);
          assert.equal(st2.state?.screen, 'setup');
          assert.equal(opfs.files.has('nk-backup.json'), false);
          assert.equal(opfs.files.has('nk-signing-out'), false);
        });
      }

      // (b) Kill between nk-signing-out write and clear()
      {
        const opfs = createMockOpfs();
        const mock = createMockExt({ origin: 'chrome' });
        await withMockNavigatorOpfs(opfs.root, async () => {
          const ctrl1 = createBackgroundController(mock.api, makeFetch(fx));
          await ctrl1.handleMessage({ type: 'connect', serverUrl: TEST_URL, email: TEST_EMAIL, masterPassword: TEST_PW, stayDuration: '4h' });
          const snap = Object.fromEntries(mock.localData);
          opfs.files.set('nk-backup.json', makeEnvelope(snap, { gen: 1, epoch: 1 }));
          opfs.files.set('nk-signing-out', JSON.stringify({ epoch: 2, deviceIds: [], unknown: true }));
          mock.localData.set(LOCAL_SIGNING_OUT, true);
          mock.localData.set(LOCAL_EPOCH, 2);
          mock.sessionData.clear();
          const ctrl2 = createBackgroundController(mock.api, makeFetch(fx));
          const st2 = await ctrl2.handleMessage({ type: 'getState' });
          assert.equal(mock.localData.has(LOCAL_ACCOUNT), false, `${action} kill-between-mark-and-clear`);
          assert.equal(st2.state?.screen, 'setup');
          assert.equal(opfs.files.has('nk-backup.json'), false);
          assert.equal(opfs.files.has('nk-signing-out'), false);
        });
      }

      // (c) Kill after set() / markUnfinishedSignOut() (backup still present, then removable on restart)
      {
        let blockDelete = true;
        const opfs = createMockOpfs({
          onRemove: (name) => {
            if (blockDelete && name === 'nk-backup.json') throw new Error('busy');
          },
        });
        const mock = createMockExt({ origin: 'chrome' });
        await withMockNavigatorOpfs(opfs.root, async () => {
          const ctrl1 = createBackgroundController(mock.api, makeFetch(fx));
          await ctrl1.handleMessage({ type: 'connect', serverUrl: TEST_URL, email: TEST_EMAIL, masterPassword: TEST_PW, stayDuration: '4h' });
          opfs.files.set('nk-backup.json', makeEnvelope(Object.fromEntries(mock.localData), { gen: 1, epoch: 1 }));
          const r1 = await ctrl1.handleMessage({ type: action });
          assert.equal(r1.ok, false);
          assert.equal(opfs.files.has('nk-signing-out'), true, `${action}: nk-signing-out must be written when backup delete fails`);
          mock.sessionData.clear();
          blockDelete = false;
          const ctrl2 = createBackgroundController(mock.api, makeFetch(fx));
          const st2 = await ctrl2.handleMessage({ type: 'getState' });
          assert.equal(mock.localData.has(LOCAL_ACCOUNT), false, `${action} kill-after-set`);
          assert.equal(st2.state?.screen, 'setup');
          assert.equal(opfs.files.has('nk-backup.json'), false);
          assert.equal(opfs.files.has('nk-signing-out'), false);
        });
      }

      // (d) Kill while removing nk-signing-out (backup already gone, epoch already saved)
      {
        let blockMarkRemove = true;
        const opfs = createMockOpfs({
          onRemove: (name) => {
            if (blockMarkRemove && name === 'nk-signing-out') throw new Error('busy');
          },
        });
        const mock = createMockExt({ origin: 'chrome' });
        await withMockNavigatorOpfs(opfs.root, async () => {
          const ctrl1 = createBackgroundController(mock.api, makeFetch(fx));
          await ctrl1.handleMessage({ type: 'connect', serverUrl: TEST_URL, email: TEST_EMAIL, masterPassword: TEST_PW, stayDuration: '4h' });
          opfs.files.set('nk-signing-out', JSON.stringify({ epoch: 2, deviceIds: [], unknown: true }));
          const r1 = await ctrl1.handleMessage({ type: action });
          assert.equal(r1.ok, true);
          assert.equal(opfs.files.has('nk-signing-out'), true, `${action}: mark stayed when remove threw`);
          const savedEpoch = mock.localData.get(LOCAL_EPOCH) as number;
          assert.ok(savedEpoch >= 2, `${action}: saved epoch must be >= mark epoch`);

          mock.sessionData.clear();
          blockMarkRemove = false;
          const ctrl2 = createBackgroundController(mock.api, makeFetch(fx));
          const st2 = await ctrl2.handleMessage({ type: 'getState' });
          assert.equal(st2.state?.screen, 'setup', `${action} kill-while-removing-mark`);
          assert.equal(opfs.files.has('nk-signing-out'), false, `${action}: stale mark cleaned up on next start`);
        });
      }
    }
  });

  it('damaged Chrome storage rollback before clear() still finishes sign-out via nk-signing-out', async () => {
    const fx = await makeFixture();
    const opfs = createMockOpfs();
    const mock = createMockExt({ origin: 'chrome' });
    await withMockNavigatorOpfs(opfs.root, async () => {
      const ctrl1 = createBackgroundController(mock.api, makeFetch(fx));
      await ctrl1.handleMessage({ type: 'connect', serverUrl: TEST_URL, email: TEST_EMAIL, masterPassword: TEST_PW, stayDuration: '4h' });
      // Simulate damaged LevelDB: pre-clear LOCAL_SIGNING_OUT/LOCAL_EPOCH write rolled back on kill,
      // leaving old account (epoch 1) in storage.local + nk-backup.json (epoch 1) + nk-signing-out (epoch 2).
      const snap = Object.fromEntries(mock.localData);
      opfs.files.set('nk-backup.json', makeEnvelope(snap, { gen: 1, epoch: 1 }));
      opfs.files.set('nk-signing-out', JSON.stringify({ epoch: 2, deviceIds: [], unknown: true }));
      mock.sessionData.clear();

      const ctrl2 = createBackgroundController(mock.api, makeFetch(fx));
      const st2 = await ctrl2.handleMessage({ type: 'getState' });
      assert.equal(mock.localData.has(LOCAL_ACCOUNT), false, 'rolled-back account must be erased via nk-signing-out');
      assert.equal(st2.state?.screen, 'setup');
      assert.equal(opfs.files.has('nk-backup.json'), false);
      assert.equal(opfs.files.has('nk-signing-out'), false);
      assert.ok((mock.localData.get(LOCAL_EPOCH) as number) >= 2);
    });
  });

  it('full disk or OPFS timeout when writing nk-signing-out never blocks clear() or fails sign-out', { timeout: 10000 }, async () => {
    const fx = await makeFixture();
    // (a) Full disk: nk-signing-out write throws QuotaExceededError, clear() still runs and removes account.
    for (const action of ['signOut', 'resetLocal'] as const) {
      let blockDelete = true;
      const opfs = createMockOpfs({
        onRemove: (name) => {
          if (blockDelete && name === 'nk-backup.json') throw new Error('busy');
        },
        onWrite: (name) => {
          if (name === 'nk-signing-out') throw new DOMException('QuotaExceededError', 'QuotaExceededError');
        },
      });
      const mock = createMockExt({ origin: 'chrome' });
      await withMockNavigatorOpfs(opfs.root, async () => {
        const ctrl = createBackgroundController(mock.api, makeFetch(fx));
        await ctrl.handleMessage({ type: 'connect', serverUrl: TEST_URL, email: TEST_EMAIL, masterPassword: TEST_PW, stayDuration: '4h' });
        opfs.files.set('nk-backup.json', makeEnvelope(Object.fromEntries(mock.localData), { gen: 1, epoch: 1 }));
        const res = await ctrl.handleMessage({ type: action });
        assert.equal(res.ok, false, `${action}: still reports unfinished sign-out because backup remained`);
        assert.equal(mock.localData.has(LOCAL_ACCOUNT), false, `${action}: clear() must still erase account on full disk`);
        assert.equal(mock.localData.has(LOCAL_SYNC_CACHE), false);
      });
    }

    // (b) OPFS timeout during nk-signing-out write: clear() still runs after bounded timeout without hanging.
    const opfsTimeout = createMockOpfs({
      onRemove: (name) => {
        if (name === 'nk-backup.json') throw new Error('busy');
      },
      onWrite: async (name) => {
        if (name === 'nk-signing-out') await new Promise<void>(() => {});
      },
    });
    const mockTimeout = createMockExt({ origin: 'chrome' });
    await withMockNavigatorOpfs(opfsTimeout.root, async () => {
      const ctrl = createBackgroundController(mockTimeout.api, makeFetch(fx));
      await ctrl.handleMessage({ type: 'connect', serverUrl: TEST_URL, email: TEST_EMAIL, masterPassword: TEST_PW, stayDuration: '4h' });
      opfsTimeout.files.set('nk-backup.json', makeEnvelope(Object.fromEntries(mockTimeout.localData), { gen: 1, epoch: 1 }));
      const t0 = Date.now();
      const res = await ctrl.handleMessage({ type: 'signOut' });
      const elapsed = Date.now() - t0;
      assert.equal(res.ok, false);
      assert.equal(mockTimeout.localData.has(LOCAL_ACCOUNT), false, 'clear() must still run after nk-signing-out timeout');
      assert.ok(elapsed < 6000, `signOut must not hang on OPFS timeout (${elapsed}ms)`);
    });
  });

  it('broken or unreadable nk-signing-out blocks restoring over empty storage but keeps healthy account usable', async () => {
    const fx = await makeFixture();
    for (const mode of ['corrupt', 'unreadable'] as const) {
      // (a) Empty storage + backup + broken/unreadable mark -> must NOT restore over empty storage.
      {
        const opfs = createMockOpfs({
          onRead: (name) => {
            if (mode === 'unreadable' && name === 'nk-signing-out') throw new Error('EIO');
          },
        });
        const mock = createMockExt({ origin: 'chrome' });
        await withMockNavigatorOpfs(opfs.root, async () => {
          const ctrl1 = createBackgroundController(mock.api, makeFetch(fx));
          await ctrl1.handleMessage({ type: 'connect', serverUrl: TEST_URL, email: TEST_EMAIL, masterPassword: TEST_PW, stayDuration: '4h' });
          opfs.files.set('nk-backup.json', makeEnvelope(Object.fromEntries(mock.localData), { gen: 1, epoch: 1 }));
          opfs.files.set(
            'nk-signing-out',
            mode === 'corrupt' ? 'not-a-number' : JSON.stringify({ epoch: 2, deviceIds: [], unknown: true }),
          );
          mock.localData.clear();
          mock.sessionData.clear();

          const ctrl2 = createBackgroundController(mock.api, makeFetch(fx));
          await assert.rejects(
            () => ctrl2.handleMessage({ type: 'getState' }),
            /Could not restore saved storage backup/,
            `${mode}: empty storage with broken mark and backup must refuse to restore`,
          );
          assert.equal(mock.localData.has(LOCAL_ACCOUNT), false, `${mode}: must not restore backup over empty storage`);
        });
      }

      // (b) Complete healthy account already in storage.local -> stays usable.
      {
        const opfs = createMockOpfs({
          onRead: (name) => {
            if (mode === 'unreadable' && name === 'nk-signing-out') throw new Error('EIO');
          },
        });
        const mock = createMockExt({ origin: 'chrome' });
        await withMockNavigatorOpfs(opfs.root, async () => {
          const ctrl1 = createBackgroundController(mock.api, makeFetch(fx));
          await ctrl1.handleMessage({ type: 'connect', serverUrl: TEST_URL, email: TEST_EMAIL, masterPassword: TEST_PW, stayDuration: '4h' });
          opfs.files.set('nk-backup.json', makeEnvelope(Object.fromEntries(mock.localData), { gen: 1, epoch: 1 }));
          opfs.files.set(
            'nk-signing-out',
            mode === 'corrupt' ? '' : JSON.stringify({ epoch: 2, deviceIds: [], unknown: true }),
          );
          mock.sessionData.clear();

          const ctrl2 = createBackgroundController(mock.api, makeFetch(fx));
          const st2 = await ctrl2.handleMessage({ type: 'getState' });
          assert.equal(st2.ok, true, `${mode}: healthy account must stay usable`);
          assert.equal(st2.state?.screen, 'locked');
          const un = await ctrl2.handleMessage({ type: 'unlock', masterPassword: TEST_PW, stayDuration: '4h' });
          assert.equal(un.ok, true, `${mode}: healthy account must still unlock`);
        });
      }
    }
  });

  it('re-sign-in as same or another account with leftover nk-signing-out still restores a later good heal backup', async () => {
    const fx1 = await makeFixture(TEST_EMAIL);
    const otherEmail = 'other-user@example.test';
    const fx2 = await makeFixture(otherEmail);
    for (const [label, secondEmail, secondFx] of [
      ['same-account', TEST_EMAIL, fx1],
      ['other-account', otherEmail, fx2],
    ] as const) {
      let blockMarkRemove = true;
      const opfs = createMockOpfs({
        onRemove: (name) => {
          if (blockMarkRemove && name === 'nk-signing-out') throw new Error('locked');
        },
      });
      const mock = createMockExt({ origin: 'chrome' });
      await withMockNavigatorOpfs(opfs.root, async () => {
        const ctrl1 = createBackgroundController(mock.api, makeFetch(fx1));
        await ctrl1.handleMessage({
          type: 'connect',
          serverUrl: TEST_URL,
          email: TEST_EMAIL,
          masterPassword: TEST_PW,
          stayDuration: '4h',
        });
        // Seed an old nk-signing-out mark (epoch 5) that refuses to be removed on sign-out.
        const oldMark = JSON.stringify({ epoch: 5, deviceIds: [], unknown: true });
        opfs.files.set('nk-signing-out', oldMark);
        const so = await ctrl1.handleMessage({ type: 'signOut' });
        assert.equal(so.ok, true);
        assert.equal(opfs.files.get('nk-signing-out'), oldMark);

        // Restart with empty session, sign in again as same or another account while old mark is still on disk.
        mock.sessionData.clear();
        const ctrl2 = createBackgroundController(mock.api, makeFetch(secondFx));
        const stBefore = await ctrl2.handleMessage({ type: 'getState' });
        assert.equal(stBefore.state?.screen, 'setup');
        const conn = await ctrl2.handleMessage({
          type: 'connect',
          serverUrl: TEST_URL,
          email: secondEmail,
          masterPassword: TEST_PW,
          stayDuration: '4h',
        });
        assert.equal(conn.ok, true, `${label}: re-sign-in must succeed`);
        const newEpoch = mock.localData.get(LOCAL_EPOCH) as number;
        assert.ok(newEpoch > 5, `${label}: new account epoch (${newEpoch}) must exceed old nk-signing-out (5)`);
        assert.equal(opfs.files.get('nk-signing-out'), oldMark, `${label}: old mark still on disk`);

        // Simulate a real interrupted heal of the new account: backup written with newEpoch > 5,
        // storage.local cleared, browser killed before restore.
        const newSnap = Object.fromEntries(mock.localData);
        const newGen = (mock.localData.get(LOCAL_STORAGE_GEN) as number) || 1;
        opfs.files.set('nk-backup.json', makeEnvelope(newSnap, { gen: newGen, epoch: newEpoch }));
        mock.localData.clear();
        mock.sessionData.clear();
        blockMarkRemove = false;

        // Fresh start: good backup MUST restore!
        const ctrl3 = createBackgroundController(mock.api, makeFetch(secondFx));
        const st3 = await ctrl3.handleMessage({ type: 'getState' });
        assert.equal(st3.ok, true, `${label}: good backup must restore even with old nk-signing-out`);
        assert.equal(st3.state?.screen, 'locked');
        assert.equal((mock.localData.get(LOCAL_ACCOUNT) as StoredAccount | undefined)?.email, secondEmail);
        assert.equal(opfs.files.has('nk-backup.json'), false, `${label}: backup removed after restore`);
        assert.equal(opfs.files.has('nk-signing-out'), false, `${label}: old mark cleaned up after restore`);
      });
    }
  });

  it('Firefox stays unchanged and never touches OPFS on signOut or resetLocal', async () => {
    const fx = await makeFixture();
    let opfsTouched = 0;
    const mock = createMockExt({ origin: 'firefox' });
    await withMockNavigatorGetDirectory(async () => {
      opfsTouched++;
      throw new Error('Firefox must not call OPFS');
    }, async () => {
      const ctrl = createBackgroundController(mock.api, makeFetch(fx));
      for (const action of ['signOut', 'resetLocal'] as const) {
        const c = await ctrl.handleMessage({
          type: 'connect',
          serverUrl: TEST_URL,
          email: TEST_EMAIL,
          masterPassword: TEST_PW,
          stayDuration: '4h',
        });
        assert.equal(c.ok, true);
        const r = await ctrl.handleMessage({ type: action });
        assert.equal(r.ok, true);
        assert.equal(r.state?.screen, 'setup');
        assert.equal(mock.localData.has(LOCAL_ACCOUNT), false);
      }
    });
    assert.equal(opfsTouched, 0, 'Firefox must never call OPFS');
  });

  it('old nk-signing-out mark never wipes a new sign-in after OPFS was unavailable (getRoot fails twice or OPFS off for session), with or without leftover backup, and later interrupted heal still restores', { timeout: 20000 }, async () => {
    const fx1 = await makeFixture(TEST_EMAIL);
    const otherEmail = 'second-user@example.test';
    const fx2 = await makeFixture(otherEmail);

    for (const opfsOutage of ['getRoot-fails-twice', 'opfs-off-whole-session'] as const) {
      for (const backupPresent of [true, false] as const) {
        let blockBackupDel = true;
        let getRootMode: 'ok' | 'fail' | 'hang' = 'ok';
        const opfs = createMockOpfs({
          onRemove: (name) => {
            if (blockBackupDel && name === 'nk-backup.json') throw new Error('busy');
          },
        });
        const mock = createMockExt({ origin: 'chrome' });

        await withMockNavigatorGetDirectory(async () => {
          if (getRootMode === 'hang') return await new Promise<FileSystemDirectoryHandle>(() => {});
          if (getRootMode === 'fail') throw new Error('transient getRoot failure');
          return opfs.root;
        }, async () => {
          // 1. Initial sign-in (account 1) at epoch 5, backup exists at epoch 5.
          const ctrl1 = createBackgroundController(mock.api, makeFetch(fx1));
          await ctrl1.handleMessage({
            type: 'connect',
            serverUrl: TEST_URL,
            email: TEST_EMAIL,
            masterPassword: TEST_PW,
            stayDuration: '4h',
          });
          mock.localData.set(LOCAL_EPOCH, 5);
          const snap1 = Object.fromEntries(mock.localData);
          opfs.files.set('nk-backup.json', makeEnvelope(snap1, { gen: 1, epoch: 5 }));

          // Sign-out cannot delete backup -> writes nk-signing-out with epoch 6 + deviceId1, then clear().
          // Simulate browser kill right after clear(): storage.local and storage.session are empty.
          const so = await ctrl1.handleMessage({ type: 'signOut' });
          assert.equal(so.ok, false);
          assert.equal(opfs.files.has('nk-signing-out'), true);
          mock.localData.clear();
          mock.sessionData.clear();
          if (!backupPresent) opfs.files.delete('nk-backup.json');

          // 2. Next start: OPFS fails (either getRoot fails twice on empty storage, or times out
          // so OPFS is off for the whole session). User signs in as a new account and gets epoch 1 (< 6).
          blockBackupDel = false;
          getRootMode = opfsOutage === 'getRoot-fails-twice' ? 'fail' : 'hang';

          const ctrl2 = createBackgroundController(mock.api, makeFetch(fx2));
          const st2 = await ctrl2.handleMessage({ type: 'getState' });
          assert.equal(st2.state?.screen, 'setup', `${opfsOutage}/${backupPresent}: empty storage opens setup`);
          const conn2 = await ctrl2.handleMessage({
            type: 'connect',
            serverUrl: TEST_URL,
            email: otherEmail,
            masterPassword: TEST_PW,
            stayDuration: '4h',
          });
          assert.equal(conn2.ok, true, `${opfsOutage}/${backupPresent}: new sign-in must succeed`);
          const acct2 = mock.localData.get(LOCAL_ACCOUNT) as StoredAccount;
          assert.equal(acct2.email, otherEmail);
          assert.equal(mock.localData.get(LOCAL_EPOCH), 1, `${opfsOutage}/${backupPresent}: new sign-in got epoch 1`);

          // 3. Start after that: OPFS works again!
          // The new account (different deviceId) MUST NOT be wiped; old backup deleted; epoch >= 6 saved; mark removed.
          getRootMode = 'ok';
          mock.sessionData.clear();
          const ctrl3 = createBackgroundController(mock.api, makeFetch(fx2));
          const st3 = await ctrl3.handleMessage({ type: 'getState' });
          assert.equal(st3.ok, true, `${opfsOutage}/${backupPresent}: getState must succeed`);
          assert.equal(st3.state?.screen, 'locked', `${opfsOutage}/${backupPresent}: new account must NOT be wiped`);
          assert.equal(
            (mock.localData.get(LOCAL_ACCOUNT) as StoredAccount | undefined)?.deviceId,
            acct2.deviceId,
            `${opfsOutage}/${backupPresent}: new account deviceId must remain`,
          );
          assert.equal(opfs.files.has('nk-backup.json'), false, `${opfsOutage}/${backupPresent}: old backup must be deleted`);
          assert.ok(
            (mock.localData.get(LOCAL_EPOCH) as number) >= 6,
            `${opfsOutage}/${backupPresent}: saved epoch must be >= mark epoch 6`,
          );
          assert.equal(opfs.files.has('nk-signing-out'), false, `${opfsOutage}/${backupPresent}: old mark must be removed`);

          // 4. Interrupted heal of the new account MUST still restore!
          const newEpoch = mock.localData.get(LOCAL_EPOCH) as number;
          const newGen = (mock.localData.get(LOCAL_STORAGE_GEN) as number) || 1;
          opfs.files.set(
            'nk-backup.json',
            makeEnvelope(Object.fromEntries(mock.localData), { gen: newGen, epoch: newEpoch, deviceId: acct2.deviceId }),
          );
          mock.localData.clear();
          mock.sessionData.clear();
          const ctrl4 = createBackgroundController(mock.api, makeFetch(fx2));
          const st4 = await ctrl4.handleMessage({ type: 'getState' });
          assert.equal(st4.ok, true, `${opfsOutage}/${backupPresent}: interrupted heal of new account must restore`);
          assert.equal(st4.state?.screen, 'locked');
          assert.equal((mock.localData.get(LOCAL_ACCOUNT) as StoredAccount | undefined)?.deviceId, acct2.deviceId);
          assert.equal(opfs.files.has('nk-backup.json'), false);
        });
      }
    }
  });

  it('nk-signing-out finishes sign-out on same-deviceId rollback and when mark has no deviceId', async () => {
    const fx = await makeFixture(TEST_EMAIL);

    // (a) Same deviceId with lower epoch = damaged-storage rollback -> finish sign-out.
    {
      const opfs = createMockOpfs();
      const mock = createMockExt({ origin: 'chrome' });
      await withMockNavigatorOpfs(opfs.root, async () => {
        const ctrl1 = createBackgroundController(mock.api, makeFetch(fx));
        await ctrl1.handleMessage({
          type: 'connect',
          serverUrl: TEST_URL,
          email: TEST_EMAIL,
          masterPassword: TEST_PW,
          stayDuration: '4h',
        });
        const acct = mock.localData.get(LOCAL_ACCOUNT) as StoredAccount;
        mock.localData.set(LOCAL_EPOCH, 2);
        opfs.files.set('nk-backup.json', makeEnvelope(Object.fromEntries(mock.localData), { gen: 1, epoch: 2 }));
        opfs.files.set('nk-signing-out', JSON.stringify({ epoch: 6, deviceIds: [acct.deviceId], unknown: false }));
        mock.sessionData.clear();

        const ctrl2 = createBackgroundController(mock.api, makeFetch(fx));
        const st2 = await ctrl2.handleMessage({ type: 'getState' });
        assert.equal(mock.localData.has(LOCAL_ACCOUNT), false, 'same-deviceId rollback must be erased');
        assert.equal(st2.state?.screen, 'setup');
        assert.equal(opfs.files.has('nk-backup.json'), false);
        assert.equal(opfs.files.has('nk-signing-out'), false);
      });
    }

    // (b) Mark without deviceId (e.g. Reset on unreadable data) with lower epoch -> finish sign-out.
    {
      const opfs = createMockOpfs();
      const mock = createMockExt({ origin: 'chrome' });
      await withMockNavigatorOpfs(opfs.root, async () => {
        const ctrl1 = createBackgroundController(mock.api, makeFetch(fx));
        await ctrl1.handleMessage({
          type: 'connect',
          serverUrl: TEST_URL,
          email: TEST_EMAIL,
          masterPassword: TEST_PW,
          stayDuration: '4h',
        });
        mock.localData.set(LOCAL_EPOCH, 1);
        opfs.files.set('nk-signing-out', JSON.stringify({ epoch: 6, deviceIds: [], unknown: true }));
        mock.sessionData.clear();

        const ctrl2 = createBackgroundController(mock.api, makeFetch(fx));
        const st2 = await ctrl2.handleMessage({ type: 'getState' });
        assert.equal(mock.localData.has(LOCAL_ACCOUNT), false, 'mark without deviceId must finish sign-out');
        assert.equal(st2.state?.screen, 'setup');
        assert.equal(opfs.files.has('nk-signing-out'), false);
      });
    }
  });

  it('interrupted repair of new account with low epoch (< markEpoch) restores new account and never old account', async () => {
    const fx1 = await makeFixture(TEST_EMAIL);
    const otherEmail = 'third-user@example.test';
    const fx2 = await makeFixture(otherEmail);

    let blockBackupDel = true;
    let opfsOff = false;
    const opfs = createMockOpfs({
      onRemove: (name) => {
        if (blockBackupDel && name === 'nk-backup.json') throw new Error('busy');
      },
    });
    const mock = createMockExt({ origin: 'chrome' });

    await withMockNavigatorGetDirectory(async () => {
      if (opfsOff) throw new Error('OPFS unavailable');
      return opfs.root;
    }, async () => {
      // 1. Old account (dev-1) at epoch 5 with undeletable backup; sign-out writes mark { epoch: 6, deviceId: dev-1 }.
      const ctrl1 = createBackgroundController(mock.api, makeFetch(fx1));
      await ctrl1.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
      const acct1 = mock.localData.get(LOCAL_ACCOUNT) as StoredAccount;
      mock.localData.set(LOCAL_EPOCH, 5);
      opfs.files.set('nk-backup.json', makeEnvelope(Object.fromEntries(mock.localData), { gen: 1, epoch: 5 }));
      const so = await ctrl1.handleMessage({ type: 'signOut' });
      assert.equal(so.ok, false);
      mock.localData.clear();
      mock.sessionData.clear();

      // 2. OPFS off during sign-in -> new account (dev-2) signed in with epoch 1.
      opfsOff = true;
      const ctrl2 = createBackgroundController(mock.api, makeFetch(fx2));
      const conn2 = await ctrl2.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: otherEmail,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
      assert.equal(conn2.ok, true);
      const acct2 = mock.localData.get(LOCAL_ACCOUNT) as StoredAccount;
      assert.notEqual(acct2.deviceId, acct1.deviceId);
      assert.equal(mock.localData.get(LOCAL_EPOCH), 1);

      // 3. OPFS returns, old backup delete still fails (so epoch stays 1 and mark stays).
      opfsOff = false;
      mock.sessionData.clear();
      const ctrl3 = createBackgroundController(mock.api, makeFetch(fx2));
      const st3 = await ctrl3.handleMessage({ type: 'getState' });
      assert.equal(st3.state?.screen, 'locked');
      assert.equal(mock.localData.get(LOCAL_EPOCH), 1, 'epoch stayed 1 because old backup could not be deleted');
      assert.equal(opfs.files.has('nk-signing-out'), true);

      // 4. Repair of new account (dev-2) writes backup with low epoch 1 and is killed right after clear().
      const newSnap = Object.fromEntries(mock.localData);
      const newGen = (mock.localData.get(LOCAL_STORAGE_GEN) as number) || 1;
      opfs.files.set('nk-backup.json', makeEnvelope(newSnap, { gen: newGen, epoch: 1, deviceId: acct2.deviceId }));
      mock.localData.clear();
      mock.sessionData.clear();
      blockBackupDel = false;

      // 5. Fresh start: backup has different deviceId (dev-2 !== dev-1) -> MUST restore new account,
      // raise saved epoch >= 6, and remove nk-signing-out.
      const ctrl4 = createBackgroundController(mock.api, makeFetch(fx2));
      const st4 = await ctrl4.handleMessage({ type: 'getState' });
      assert.equal(st4.ok, true, 'interrupted repair of new account with low epoch must restore');
      assert.equal(st4.state?.screen, 'locked');
      assert.equal((mock.localData.get(LOCAL_ACCOUNT) as StoredAccount | undefined)?.deviceId, acct2.deviceId);
      assert.ok((mock.localData.get(LOCAL_EPOCH) as number) >= 6, 'restored new account epoch must be raised >= mark epoch');
      assert.equal(opfs.files.has('nk-backup.json'), false);
      assert.equal(opfs.files.has('nk-signing-out'), false);

      // 6. Control: backup with same deviceId (dev-1) or null deviceId at low epoch 1 < 6 is NEVER restored.
      for (const badDeviceId of [acct1.deviceId, null] as const) {
        opfs.files.set('nk-signing-out', JSON.stringify({ epoch: 6, deviceIds: [acct1.deviceId], unknown: false }));
        opfs.files.set('nk-backup.json', makeEnvelope(newSnap, { gen: 1, epoch: 1, deviceId: badDeviceId }));
        mock.localData.clear();
        mock.sessionData.clear();
        const ctrlBad = createBackgroundController(mock.api, makeFetch(fx1));
        const stBad = await ctrlBad.handleMessage({ type: 'getState' });
        assert.equal(mock.localData.has(LOCAL_ACCOUNT), false, `backup with deviceId=${badDeviceId} must not restore`);
        assert.equal(stBad.state?.screen, 'setup');
      }
    });
  });

  it('clearLocalFallback writes bounded nk-signing-out with deviceId (or null), survives kill after clear(), handles mark write failure, cleans old mark only after epoch save, and preserves later new sign-in', async () => {
    const fx1 = await makeFixture(TEST_EMAIL);
    const otherEmail = 'fallback-new@example.test';
    const fx2 = await makeFixture(otherEmail);

    // (a) Kill between clear() and set() in clearLocalFallback with undeletable backup + readable deviceId:
    // account must NOT come back on fresh start and sign-out must finish.
    {
      let blockDelete = true;
      let killed = false;
      let notifyKilled!: () => void;
      const killedPromise = new Promise<void>((r) => { notifyKilled = r; });
      const opfs = createMockOpfs({
        onRemove: (name) => {
          if (blockDelete && name === 'nk-backup.json') throw new Error('busy');
        },
      });
      const mock = createMockExt({
        origin: 'chrome',
        hooks: {
          onLocalClear: () => {
            if (!killed) {
              killed = true;
              notifyKilled();
            }
          },
          onLocalGet: () => (killed ? new Promise<void>(() => {}) : undefined),
          onLocalSet: () => (killed ? new Promise<void>(() => {}) : undefined),
        },
      });
      await withMockNavigatorOpfs(opfs.root, async () => {
        const ctrl1 = createBackgroundController(mock.api, makeFetch(fx1));
        await ctrl1.handleMessage({
          type: 'connect',
          serverUrl: TEST_URL,
          email: TEST_EMAIL,
          masterPassword: TEST_PW,
          stayDuration: '4h',
        });
        const acct1 = mock.localData.get(LOCAL_ACCOUNT) as StoredAccount;
        opfs.files.set('nk-backup.json', makeEnvelope(Object.fromEntries(mock.localData), { gen: 1, epoch: 1 }));

        void clearLocalFallback(mock.api).catch(() => {});
        await killedPromise;
        assert.equal(opfs.files.has('nk-signing-out'), true, 'fallback must write nk-signing-out before clear()');
        const markParsed = JSON.parse(opfs.files.get('nk-signing-out')!) as { epoch: number; deviceIds: string[]; unknown: boolean };
        assert.deepEqual(markParsed.deviceIds, [acct1.deviceId], 'fallback mark must include readable deviceId');
        assert.equal(markParsed.unknown, false);

        // Fresh start with empty storage.local and empty storage.session; backup delete now succeeds.
        blockDelete = false;
        const mockAfter = createMockExt({ origin: 'chrome' });
        const ctrl2 = createBackgroundController(mockAfter.api, makeFetch(fx1));
        const st2 = await ctrl2.handleMessage({ type: 'getState' });
        assert.equal(mockAfter.localData.has(LOCAL_ACCOUNT), false, 'fallback kill after clear() must not restore account');
        assert.equal(st2.state?.screen, 'setup');
        assert.equal(opfs.files.has('nk-backup.json'), false);
        assert.equal(opfs.files.has('nk-signing-out'), false);
      });
    }

    // (b) Mark write failing in clearLocalFallback must never block clear(), and unreadable deviceId stores null.
    {
      let failGetBeforeClear = false;
      let failMarkWrite = true;
      const opfs = createMockOpfs({
        onRemove: (name) => {
          if (name === 'nk-backup.json') throw new Error('busy');
        },
        onWrite: (name) => {
          if (failMarkWrite && name === 'nk-signing-out') {
            throw new DOMException('QuotaExceededError', 'QuotaExceededError');
          }
        },
      });
      const mock = createMockExt({
        origin: 'chrome',
        hooks: {
          onLocalGet: (keys) => {
            if (failGetBeforeClear && Array.isArray(keys) && keys.includes(LOCAL_EPOCH)) {
              throw new Error('storage unreadable');
            }
          },
        },
      });
      await withMockNavigatorOpfs(opfs.root, async () => {
        const ctrl = createBackgroundController(mock.api, makeFetch(fx1));
        await ctrl.handleMessage({
          type: 'connect',
          serverUrl: TEST_URL,
          email: TEST_EMAIL,
          masterPassword: TEST_PW,
          stayDuration: '4h',
        });
        opfs.files.set('nk-backup.json', makeEnvelope(Object.fromEntries(mock.localData), { gen: 1, epoch: 1 }));
        failGetBeforeClear = true;
        // 1) Mark write fails -> clear() still runs and erases account.
        await assert.rejects(() => clearLocalFallback(mock.api), /Data still present/);
        assert.equal(mock.localData.has(LOCAL_ACCOUNT), false, 'mark write failure must not block clear()');

        // 2) Mark write succeeds, deviceId unreadable before clear() -> stores deviceId: null.
        failMarkWrite = false;
        mock.localData.set(LOCAL_ACCOUNT, { deviceId: 'ignored-unreadable' });
        await assert.rejects(() => clearLocalFallback(mock.api), /Data still present/);
        const markParsed = JSON.parse(opfs.files.get('nk-signing-out')!) as { epoch: number; deviceIds: string[]; unknown: boolean };
        assert.equal(markParsed.unknown, true, 'unreadable account must set unknown: true');
        failGetBeforeClear = false;
      });
    }

    // (c) Clean fallback Reset removes old nk-signing-out ONLY after backups are gone and epoch is saved.
    {
      const events: string[] = [];
      let failEpochSet = true;
      const opfs = createMockOpfs({
        onRemove: (name) => { events.push(`opfs.remove:${name}`); },
      });
      const mock = createMockExt({
        origin: 'chrome',
        hooks: {
          onLocalClear: () => { events.push('local.clear'); },
          onLocalSet: (items) => {
            if (LOCAL_EPOCH in items) {
              events.push('local.set:epoch');
              if (failEpochSet) throw new Error('QuotaExceededError');
            }
          },
        },
      });
      await withMockNavigatorOpfs(opfs.root, async () => {
        // When epoch save fails, old mark must stay.
        opfs.files.set('nk-signing-out', JSON.stringify({ epoch: 5, deviceIds: ['old-dev'], unknown: false }));
        await clearLocalFallback(mock.api);
        assert.equal(opfs.files.has('nk-signing-out'), true, 'old mark must stay if epoch save failed');

        // When epoch save succeeds, mark is removed AFTER backups and AFTER local.set:epoch.
        events.length = 0;
        failEpochSet = false;
        opfs.files.set('nk-backup.json', makeEnvelope({}, { gen: 1, epoch: 1 }));
        await clearLocalFallback(mock.api);
        assert.equal(opfs.files.has('nk-signing-out'), false, 'clean fallback Reset must leave no old mark');
        const bakIdx = events.indexOf('opfs.remove:nk-backup.json');
        const clearIdx = events.indexOf('local.clear');
        const setIdx = events.indexOf('local.set:epoch');
        const markIdx = events.indexOf('opfs.remove:nk-signing-out');
        assert.ok(bakIdx >= 0 && bakIdx < clearIdx && clearIdx < setIdx && setIdx < markIdx, `wrong order: ${JSON.stringify(events)}`);
      });
    }

    // (d) New sign-in after a fallback Reset (with OPFS off during sign-in) stays intact when OPFS returns.
    {
      let blockDelete = true;
      let opfsOff = false;
      const opfs = createMockOpfs({
        onRemove: (name) => {
          if (blockDelete && name === 'nk-backup.json') throw new Error('busy');
        },
      });
      const mock = createMockExt({ origin: 'chrome' });
      await withMockNavigatorGetDirectory(async () => {
        if (opfsOff) throw new Error('OPFS unavailable');
        return opfs.root;
      }, async () => {
        const ctrl1 = createBackgroundController(mock.api, makeFetch(fx1));
        await ctrl1.handleMessage({
          type: 'connect',
          serverUrl: TEST_URL,
          email: TEST_EMAIL,
          masterPassword: TEST_PW,
          stayDuration: '4h',
        });
        opfs.files.set('nk-backup.json', makeEnvelope(Object.fromEntries(mock.localData), { gen: 1, epoch: 1 }));
        await assert.rejects(() => clearLocalFallback(mock.api), /Data still present/);
        // Simulate kill right after clear() -> empty storage.local, OPFS has mark with dev-1 + old backup.
        mock.localData.clear();
        mock.sessionData.clear();

        // User signs in as new account while OPFS is unavailable -> gets epoch 1 (< Date.now() mark).
        opfsOff = true;
        blockDelete = false;
        const ctrl2 = createBackgroundController(mock.api, makeFetch(fx2));
        const conn2 = await ctrl2.handleMessage({
          type: 'connect',
          serverUrl: TEST_URL,
          email: otherEmail,
          masterPassword: TEST_PW,
          stayDuration: '4h',
        });
        assert.equal(conn2.ok, true);
        const acct2 = mock.localData.get(LOCAL_ACCOUNT) as StoredAccount;

        // OPFS returns -> new sign-in must stay intact, old backup deleted, mark cleaned!
        opfsOff = false;
        mock.sessionData.clear();
        const ctrl3 = createBackgroundController(mock.api, makeFetch(fx2));
        const st3 = await ctrl3.handleMessage({ type: 'getState' });
        assert.equal(st3.ok, true);
        assert.equal(st3.state?.screen, 'locked', 'new sign-in after fallback Reset must stay intact');
        assert.equal((mock.localData.get(LOCAL_ACCOUNT) as StoredAccount | undefined)?.deviceId, acct2.deviceId);
        assert.equal(opfs.files.has('nk-backup.json'), false);
        assert.equal(opfs.files.has('nk-signing-out'), false);
      });
    }
  });

  it('Case 1: repeat Reset after empty storage never loses signed-out deviceId and preserves later new sign-in (background & popup fallback)', async () => {
    const fxA = await makeFixture(TEST_EMAIL);
    const emailB = 'case1-b@example.test';
    const fxB = await makeFixture(emailB);

    for (const pathKind of ['background', 'popup-fallback'] as const) {
      let blockDelete = true;
      let opfsOff = false;
      const opfs = createMockOpfs({
        onRemove: (name) => {
          if (blockDelete && name === 'nk-backup.json') throw new Error('busy');
        },
      });
      const mock = createMockExt({ origin: 'chrome' });

      await withMockNavigatorGetDirectory(async () => {
        if (opfsOff) throw new Error('OPFS unavailable');
        return opfs.root;
      }, async () => {
        const ctrl1 = createBackgroundController(mock.api, makeFetch(fxA));
        await ctrl1.handleMessage({
          type: 'connect',
          serverUrl: TEST_URL,
          email: TEST_EMAIL,
          masterPassword: TEST_PW,
          stayDuration: '4h',
        });
        mock.localData.set(LOCAL_EPOCH, 5);
        opfs.files.set('nk-backup.json', makeEnvelope(Object.fromEntries(mock.localData), { gen: 1, epoch: 5 }));

        // Reset #1 (account A present) -> fails because backup is undeletable.
        if (pathKind === 'background') {
          const r1 = await ctrl1.handleMessage({ type: 'resetLocal' });
          assert.equal(r1.ok, false);
          // Reset #2 (account A is now absent from storage.local).
          const r2 = await ctrl1.handleMessage({ type: 'resetLocal' });
          assert.equal(r2.ok, false);
        } else {
          await assert.rejects(() => clearLocalFallback(mock.api), /Data still present/);
          await assert.rejects(() => clearLocalFallback(mock.api), /Data still present/);
        }

        // Simulate kill after clear(): empty storage.local, empty session, OPFS off for B's sign-in.
        mock.localData.clear();
        mock.sessionData.clear();
        opfsOff = true;
        blockDelete = false;

        const ctrl2 = createBackgroundController(mock.api, makeFetch(fxB));
        const connB = await ctrl2.handleMessage({
          type: 'connect',
          serverUrl: TEST_URL,
          email: emailB,
          masterPassword: TEST_PW,
          stayDuration: '4h',
        });
        assert.equal(connB.ok, true);
        const acctB = mock.localData.get(LOCAL_ACCOUNT) as StoredAccount;

        // Next start: OPFS returns -> account B MUST stay intact!
        opfsOff = false;
        mock.sessionData.clear();
        const ctrl3 = createBackgroundController(mock.api, makeFetch(fxB));
        const st3 = await ctrl3.handleMessage({ type: 'getState' });
        assert.equal(st3.ok, true, `${pathKind}: getState must succeed`);
        assert.equal(st3.state?.screen, 'locked', `${pathKind}: new account B must NOT be erased after repeat Reset`);
        assert.equal((mock.localData.get(LOCAL_ACCOUNT) as StoredAccount | undefined)?.deviceId, acctB.deviceId);
        assert.equal(opfs.files.has('nk-backup.json'), false);
        assert.equal(opfs.files.has('nk-signing-out'), false);
      });
    }
  });

  it('Case 2: sign out A (backup A undeletable), sign in B, sign out B + kill after clear() never restores signed-out A (background & popup fallback)', async () => {
    const fxA = await makeFixture(TEST_EMAIL);
    const emailB = 'case2-b@example.test';
    const fxB = await makeFixture(emailB);

    for (const pathKind of ['background', 'popup-fallback'] as const) {
      let blockDelete = true;
      let opfsOff = false;
      const opfs = createMockOpfs({
        onRemove: (name) => {
          if (blockDelete && name === 'nk-backup.json') throw new Error('busy');
        },
      });
      const mock = createMockExt({ origin: 'chrome' });

      await withMockNavigatorGetDirectory(async () => {
        if (opfsOff) throw new Error('OPFS unavailable');
        return opfs.root;
      }, async () => {
        // 1. Sign in A (epoch 5), seed undeletable backup A (epoch 5, deviceId A).
        const ctrl1 = createBackgroundController(mock.api, makeFetch(fxA));
        await ctrl1.handleMessage({
          type: 'connect',
          serverUrl: TEST_URL,
          email: TEST_EMAIL,
          masterPassword: TEST_PW,
          stayDuration: '4h',
        });
        mock.localData.set(LOCAL_EPOCH, 5);
        opfs.files.set('nk-backup.json', makeEnvelope(Object.fromEntries(mock.localData), { gen: 1, epoch: 5 }));

        // 2. Sign out / Reset A -> mark includes A, backup A stays.
        if (pathKind === 'background') {
          const rA = await ctrl1.handleMessage({ type: 'signOut' });
          assert.equal(rA.ok, false);
        } else {
          await assert.rejects(() => clearLocalFallback(mock.api), /Data still present/);
        }
        mock.localData.clear();
        mock.sessionData.clear();

        // 3. Sign in B while OPFS is off (backup A still undeletable).
        opfsOff = true;
        const ctrl2 = createBackgroundController(mock.api, makeFetch(fxB));
        const connB = await ctrl2.handleMessage({
          type: 'connect',
          serverUrl: TEST_URL,
          email: emailB,
          masterPassword: TEST_PW,
          stayDuration: '4h',
        });
        assert.equal(connB.ok, true);

        // 4. OPFS works again, backup A STILL undeletable -> sign out / Reset B, then kill right after clear().
        opfsOff = false;
        mock.sessionData.clear();
        const ctrl3 = createBackgroundController(mock.api, makeFetch(fxB));
        if (pathKind === 'background') {
          const rB = await ctrl3.handleMessage({ type: 'signOut' });
          assert.equal(rB.ok, false);
        } else {
          await assert.rejects(() => clearLocalFallback(mock.api), /Data still present/);
        }
        // Kill right after clear(): storage.local and storage.session empty; backup A now deletable on next start.
        mock.localData.clear();
        mock.sessionData.clear();
        blockDelete = false;

        // 5. Next start: signed-out A MUST NEVER come back!
        const ctrl4 = createBackgroundController(mock.api, makeFetch(fxA));
        const st4 = await ctrl4.handleMessage({ type: 'getState' });
        assert.equal(mock.localData.has(LOCAL_ACCOUNT), false, `${pathKind}: signed-out account A must NEVER return`);
        assert.equal(st4.state?.screen, 'setup', `${pathKind}: sign-out must finish to setup`);
        assert.equal(opfs.files.has('nk-backup.json'), false);
        assert.equal(opfs.files.has('nk-signing-out'), false);
      });
    }
  });

  it('nk-signing-out sets unknown on read failure/timeout, handles hanging local.get in fallback, preserves epoch on clock rollback, and removes mark on clean sign-out/Reset', { timeout: 15000 }, async () => {
    const fx = await makeFixture(TEST_EMAIL);

    // (a) unknown via backup read failure in background signOut + unknown via hanging storage.local.get in fallback.
    {
      const opfs = createMockOpfs({
        onRemove: (name) => {
          if (name === 'nk-backup.json') throw new Error('busy');
        },
        onRead: (name) => {
          if (name === 'nk-backup.json') throw new Error('EIO');
        },
      });
      const mock = createMockExt({ origin: 'chrome' });
      await withMockNavigatorOpfs(opfs.root, async () => {
        const ctrl = createBackgroundController(mock.api, makeFetch(fx));
        await ctrl.handleMessage({
          type: 'connect',
          serverUrl: TEST_URL,
          email: TEST_EMAIL,
          masterPassword: TEST_PW,
          stayDuration: '4h',
        });
        opfs.files.set('nk-backup.json', makeEnvelope(Object.fromEntries(mock.localData), { gen: 1, epoch: 1 }));
        const r = await ctrl.handleMessage({ type: 'signOut' });
        assert.equal(r.ok, false);
        const parsed = JSON.parse(opfs.files.get('nk-signing-out')!) as { epoch: number; deviceIds: string[]; unknown: boolean };
        assert.equal(parsed.unknown, true, 'unreadable leftover backup must set unknown: true');
      });
    }

    // (b) Hanging storage.local.get in clearLocalFallback times out cleanly, sets unknown: true, and still reaches clear().
    {
      let hangLocalGet = true;
      const opfs = createMockOpfs({
        onRemove: (name) => {
          if (name === 'nk-backup.json') throw new Error('busy');
        },
      });
      const mock = createMockExt({
        origin: 'chrome',
        hooks: {
          onLocalGet: (keys) => {
            if (hangLocalGet && Array.isArray(keys) && keys.includes(LOCAL_EPOCH)) {
              return new Promise<void>(() => {});
            }
          },
        },
      });
      await withMockNavigatorOpfs(opfs.root, async () => {
        mock.localData.set(LOCAL_ACCOUNT, { deviceId: 'dev-hang' });
        opfs.files.set('nk-backup.json', makeEnvelope({ [LOCAL_ACCOUNT]: { deviceId: 'dev-hang' } }, { gen: 1, epoch: 1, deviceId: 'dev-hang' }));
        const t0 = Date.now();
        await assert.rejects(() => clearLocalFallback(mock.api), /Data still present/);
        const elapsed = Date.now() - t0;
        assert.equal(mock.localData.has(LOCAL_ACCOUNT), false, 'hanging storage.local.get must still reach clear()');
        assert.ok(elapsed < 6000, `fallback must not hang (${elapsed}ms)`);
        const parsed = JSON.parse(opfs.files.get('nk-signing-out')!) as { epoch: number; deviceIds: string[]; unknown: boolean };
        assert.equal(parsed.unknown, true, 'timed-out storage.local.get must set unknown: true');
        assert.ok(parsed.deviceIds.includes('dev-hang'), 'readable backup deviceId still merged');
        hangLocalGet = false;
      });
    }

    // (c) Clock moved back never lowers existing nk-signing-out epoch in clearLocalFallback.
    {
      const opfs = createMockOpfs({
        onRemove: (name) => {
          if (name === 'nk-backup.json') throw new Error('busy');
        },
      });
      const mock = createMockExt({ origin: 'chrome' });
      const futureEpoch = Date.now() + 86_400_000;
      await withMockNavigatorOpfs(opfs.root, async () => {
        opfs.files.set('nk-signing-out', JSON.stringify({ epoch: futureEpoch, deviceIds: ['dev-old'], unknown: false }));
        opfs.files.set('nk-backup.json', makeEnvelope({}, { gen: 1, epoch: 100, deviceId: 'dev-old' }));
        await assert.rejects(() => clearLocalFallback(mock.api), /Data still present/);
        const parsed = JSON.parse(opfs.files.get('nk-signing-out')!) as { epoch: number; deviceIds: string[]; unknown: boolean };
        assert.equal(parsed.epoch, futureEpoch, 'clock rollback must never lower nk-signing-out epoch');
        assert.deepEqual(parsed.deviceIds, ['dev-old']);
        assert.equal(parsed.unknown, false);
      });
    }

    // (d) Clean sign-out and clean Reset still remove an existing nk-signing-out mark.
    for (const action of ['signOut', 'resetLocal'] as const) {
      const opfs = createMockOpfs();
      const mock = createMockExt({ origin: 'chrome' });
      await withMockNavigatorOpfs(opfs.root, async () => {
        const ctrl = createBackgroundController(mock.api, makeFetch(fx));
        await ctrl.handleMessage({
          type: 'connect',
          serverUrl: TEST_URL,
          email: TEST_EMAIL,
          masterPassword: TEST_PW,
          stayDuration: '4h',
        });
        opfs.files.set('nk-signing-out', JSON.stringify({ epoch: 1, deviceIds: ['stale'], unknown: false }));
        const r = await ctrl.handleMessage({ type: action });
        assert.equal(r.ok, true, `${action}: clean action must succeed`);
        assert.equal(opfs.files.has('nk-signing-out'), false, `${action}: clean action must remove mark`);
      });
    }
  });

  it('eraseAccount and resetLocalInQueue persist merged epoch from OPFS nk-signing-out on fresh wakeup', async () => {
    const fx = await makeFixture();
    const highMarkEpoch = Date.now() + 86_400_000;

    for (const action of ['signOut', 'resetLocal'] as const) {
      let blockDelete = true;
      let cleared = false;
      const epochsAfterClear: number[] = [];
      const opfs = createMockOpfs({
        onRemove: (name) => {
          if (blockDelete && name === 'nk-backup.json') throw new Error('busy');
        },
      });
      const mock = createMockExt({
        origin: 'chrome',
        hooks: {
          onLocalClear: () => {
            cleared = true;
          },
          onLocalSet: (items) => {
            if (cleared && typeof items[LOCAL_EPOCH] === 'number') {
              epochsAfterClear.push(items[LOCAL_EPOCH] as number);
            }
          },
        },
      });
      await withMockNavigatorOpfs(opfs.root, async () => {
        // Seed an account at a low local epoch, then simulate a fresh background wakeup
        // where OPFS already holds a higher-epoch nk-signing-out mark (not yet loaded in memory).
        const seed = createBackgroundController(mock.api, makeFetch(fx));
        await seed.handleMessage({
          type: 'connect',
          serverUrl: TEST_URL,
          email: TEST_EMAIL,
          masterPassword: TEST_PW,
          stayDuration: '4h',
        });
        const snap = Object.fromEntries(mock.localData);
        opfs.files.set('nk-backup.json', makeEnvelope(snap, { gen: 1, epoch: 1 }));
        opfs.files.set(
          'nk-signing-out',
          JSON.stringify({ epoch: highMarkEpoch, deviceIds: ['dev-older'], unknown: true }),
        );
        mock.sessionData.clear();
        cleared = false;
        epochsAfterClear.length = 0;

        // Fresh controller: prepareRead has NOT run yet, so in-memory signingOutMarkEpoch is 0.
        const ctrl = createBackgroundController(mock.api, makeFetch(fx));
        const res = await ctrl.handleMessage({ type: action });
        assert.equal(res.ok, false, `${action}: leftover backup keeps sign-out unfinished`);

        assert.ok(epochsAfterClear.length > 0, `${action}: must persist LOCAL_EPOCH after clear()`);
        for (const written of epochsAfterClear) {
          assert.equal(
            written >= highMarkEpoch,
            true,
            `${action}: every LOCAL_EPOCH written after markSigningOut (${written}) must be >= merged OPFS mark epoch (${highMarkEpoch})`,
          );
        }

        const savedEpoch = mock.localData.get(LOCAL_EPOCH);
        assert.equal(
          typeof savedEpoch === 'number' && savedEpoch >= highMarkEpoch,
          true,
          `${action}: LOCAL_EPOCH (${String(savedEpoch)}) must be >= merged OPFS mark epoch (${highMarkEpoch})`,
        );

        const unsavedRec = mock.sessionData.get(SESSION_UNSAVED) as { epoch?: number } | undefined;
        assert.equal(
          typeof unsavedRec?.epoch === 'number' && unsavedRec.epoch >= highMarkEpoch,
          true,
          `${action}: SESSION_UNSAVED.epoch (${String(unsavedRec?.epoch)}) must be >= merged OPFS mark epoch (${highMarkEpoch})`,
        );

        blockDelete = false;
      });
    }
  });

  it('R2 crash recovery preserves merged OPFS nk-signing-out epoch when prepareRead could not read the mark', async () => {
    const fx = await makeFixture();
    const highMarkEpoch = Date.now() + 86_400_000;
    let blockDelete = true;
    let markReads = 0;
    let cleared = false;
    const epochsAfterClear: number[] = [];

    const opfs = createMockOpfs({
      onRead: (name) => {
        if (name === 'nk-signing-out') {
          markReads++;
          // Simulate a transient OPFS read error during prepareRead; later merge reads succeed.
          if (markReads === 1) throw new Error('transient read error');
        }
      },
      onRemove: (name) => {
        if (blockDelete && name === 'nk-backup.json') throw new Error('busy');
      },
    });

    const mock = createMockExt({
      origin: 'chrome',
      hooks: {
        onLocalClear: () => {
          cleared = true;
        },
        onLocalSet: (items) => {
          if (cleared && typeof items[LOCAL_EPOCH] === 'number') {
            epochsAfterClear.push(items[LOCAL_EPOCH] as number);
          }
        },
      },
    });

    await withMockNavigatorOpfs(opfs.root, async () => {
      const seed = createBackgroundController(mock.api, makeFetch(fx));
      await seed.handleMessage({
        type: 'connect',
        serverUrl: TEST_URL,
        email: TEST_EMAIL,
        masterPassword: TEST_PW,
        stayDuration: '4h',
      });
      const snap = Object.fromEntries(mock.localData);
      opfs.files.set('nk-backup.json', makeEnvelope(snap, { gen: 1, epoch: 1 }));
      opfs.files.set(
        'nk-signing-out',
        JSON.stringify({ epoch: highMarkEpoch, deviceIds: ['dev-older'], unknown: true }),
      );
      mock.localData.set(LOCAL_SIGNING_OUT, true);
      mock.sessionData.clear();
      cleared = false;
      epochsAfterClear.length = 0;
      markReads = 0;

      // Fresh controller enters R2 crash recovery via getState.
      const ctrl = createBackgroundController(mock.api, makeFetch(fx));
      const res = await ctrl.handleMessage({ type: 'getState' });
      assert.equal(res.ok, true);
      assert.equal(res.state?.screen, 'locked');
      assert.ok(res.state?.signOutNote, 'unfinished R2 crash recovery must keep signOutNote');
      assert.ok(markReads >= 2, 'prepareRead must fail first read and eraseAccount merge must succeed');

      assert.ok(epochsAfterClear.length > 0, 'R2 recovery must persist LOCAL_EPOCH after clear()');
      for (const written of epochsAfterClear) {
        assert.equal(
          written >= highMarkEpoch,
          true,
          `R2 recovery: every LOCAL_EPOCH written after clear() (${written}) must be >= merged OPFS mark epoch (${highMarkEpoch})`,
        );
      }

      const savedEpoch = mock.localData.get(LOCAL_EPOCH);
      assert.equal(
        typeof savedEpoch === 'number' && savedEpoch >= highMarkEpoch,
        true,
        `R2 recovery: LOCAL_EPOCH (${String(savedEpoch)}) must be >= merged OPFS mark epoch (${highMarkEpoch})`,
      );

      const unsavedRec = mock.sessionData.get(SESSION_UNSAVED) as { epoch?: number } | undefined;
      assert.equal(
        typeof unsavedRec?.epoch === 'number' && unsavedRec.epoch >= highMarkEpoch,
        true,
        `R2 recovery: SESSION_UNSAVED.epoch (${String(unsavedRec?.epoch)}) must be >= merged OPFS mark epoch (${highMarkEpoch})`,
      );

      blockDelete = false;
    });
  });
});
