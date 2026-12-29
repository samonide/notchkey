import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { createBackgroundController } from '../src/background/controller.js';
import { createStorageHealer } from '../src/background/storage-heal.js';
import { bytesToBase64, randomBytes, utf8ToBytes } from '../src/crypto/bytes.js';
import { encryptV2Text } from '../src/crypto/cose.js';
import { encryptV1 } from '../src/crypto/enc-v1.js';
import { deriveMasterKey, stretchMasterKey } from '../src/crypto/kdf.js';
import { formatUntilLabel } from '../src/lock/state.js';
import type { WebExtApi } from '../src/platform/ext.js';
import { LOCAL_EPOCH } from '../src/platform/storage-keys.js';
import type { BgResponse, PopupStateSnapshot, ServerNote } from '../src/types/messages.js';
import type { KdfParams, StoredAccount, StoredPrefs } from '../src/types/vault.js';
import { makeV2UserKey, signedAccountKeys } from './v2-account-keys.js';

type Json = Record<string, any>;

const SERVER = 'https://vault.example.test';
const EMAIL = 'alice@example.test';
const PW1 = 'Old-Master-Pass-1!';
const PW2 = 'New-Master-Pass-2!';
const KDF1: KdfParams = { kdf: 0, iterations: 600_000 };
const KDF2: KdfParams = { kdf: 0, iterations: 600_001 };

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });

const okState = (res: BgResponse): PopupStateSnapshot => {
  assert.ok(res.ok, `expected ok response, got: ${res.ok ? '' : res.error}`);
  return res.state;
};

function makeBrowser(
  kind: 'chrome' | 'firefox' = 'firefox',
  onLocalSet?: (items: Json) => void,
) {
  const local = new Map<string, any>();
  const session = new Map<string, any>();
  const files = new Map<string, string>();
  const fail = { localSet: false, opfsWrite: '', opfsRead: '', opfs: false };

  const area = (map: Map<string, any>, isLocal: boolean) => ({
    async get(keys?: string | string[] | null) {
      const list = keys == null ? [...map.keys()] : Array.isArray(keys) ? keys : [keys];
      return Object.fromEntries(list.filter((k) => map.has(k)).map((k) => [k, structuredClone(map.get(k))]));
    },
    async set(items: Json) {
      if (isLocal) {
        onLocalSet?.(items);
        if (fail.localSet) throw new Error('QuotaExceededError');
      }
      for (const [k, v] of Object.entries(items)) map.set(k, structuredClone(v));
    },
    async remove(keys: string | string[]) {
      for (const k of Array.isArray(keys) ? keys : [keys]) map.delete(k);
    },
    async clear() {
      map.clear();
    },
  });

  const ext = {
    storage: { local: area(local, true), session: area(session, false) },
    alarms: { create() {}, async clear() { return true; }, onAlarm: { addListener() {} } },
    permissions: { async contains() { return true; }, async request() { return true; } },
    runtime: {
      id: 'test-ext',
      async sendMessage() {},
      getURL: (p: string) => `${kind === 'chrome' ? 'chrome' : 'moz'}-extension://testid/${p}`,
      onMessage: { addListener() {} },
    },
  } as unknown as WebExtApi;

  const notFound = () => Object.assign(new Error('not found'), { name: 'NotFoundError' });
  const handle = (first: string) => {
    let name = first;
    return {
      async getFile() {
        if (fail.opfsRead === name) throw new Error('read failed');
        return new File([files.get(name)!], name);
      },
      async createWritable() {
        let text = '';
        return {
          async write(chunk: string) { text += chunk; },
          async close() {
            if (fail.opfsWrite === name) throw new Error('QuotaExceededError');
            files.set(name, text);
          },
          async abort() {},
        };
      },
      async move(to: string) {
        files.set(to, files.get(name)!);
        files.delete(name);
        name = to;
      },
    };
  };
  const root = {
    async getFileHandle(name: string, opts?: { create?: boolean }) {
      if (!files.has(name)) {
        if (!opts?.create) throw notFound();
        files.set(name, '');
      }
      return handle(name);
    },
    async *keys() {
      yield* [...files.keys()];
    },
    async removeEntry(name: string) {
      if (!files.delete(name)) throw notFound();
    },
  };
  Object.defineProperty(globalThis, 'navigator', {
    configurable: true,
    value: kind === 'chrome'
      ? {
          storage: {
            getDirectory: async () => {
              if (fail.opfs) throw new Error('OPFS unavailable');
              return root;
            },
          },
        }
      : {},
  });

  return { ext, local, session, files, fail };
}

async function makeV1Fixture(pw: string, kdf: KdfParams, email = EMAIL) {
  const mk = await deriveMasterKey(pw, email, kdf);
  const stretched = await stretchMasterKey(mk);
  const userKey = randomBytes(64);
  const wrappedUserKey = await encryptV1(userKey, stretched);
  const cipherName = await encryptV1(utf8ToBytes('Bank'), userKey);
  return { email, pw, kdf, wrappedUserKey, cipherName };
}

async function makeV2Fixture() {
  const userKey = makeV2UserKey();
  const stretched1 = await stretchMasterKey(await deriveMasterKey(PW1, EMAIL, KDF1));
  const stretched2 = await stretchMasterKey(await deriveMasterKey(PW2, EMAIL, KDF1));
  const wrapped1 = await encryptV1(userKey, stretched1);
  const wrapped2 = await encryptV1(userKey, stretched2);
  const cipherName = `7.${bytesToBase64(await encryptV2Text('Bank', userKey))}`;
  const keysV1 = await signedAccountKeys({ userKey, version: 1 });
  const keysV2 = await signedAccountKeys({ userKey, version: 2 });
  const keysV3 = await signedAccountKeys({ userKey, version: 3 });
  const downgraded = {
    publicKeyEncryptionKeyPair: { wrappedPrivateKey: '2.AAAA|AAAA|AAAA', publicKey: 'AAAA', signedPublicKey: null },
    signatureKeyPair: null,
    securityState: null,
  };
  return { userKey, wrapped1, wrapped2, cipherName, keysV1, keysV2, keysV3, downgraded };
}

describe('SESSION_UNSAVED design guarantees', () => {
  it('stores only encrypted account fields and prefs (never user key or password)', async () => {
    const oldFx = await makeV1Fixture(PW1, KDF1);
    const newFx = await makeV1Fixture(PW2, KDF2);
    let serverFx = oldFx;
    let failUnlock = false;

    const b = makeBrowser('firefox', (items) => {
      if (failUnlock && 'account' in items && 'prefs' in items) {
        failUnlock = false;
        throw new Error('QuotaExceededError');
      }
    });
    const fetchImpl: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.endsWith('/prelogin/password')) return json({ kdf: serverFx.kdf.kdf, kdfIterations: serverFx.kdf.iterations });
      if (url.endsWith('/identity/connect/token')) {
        if (String(init?.body ?? '').includes('refresh_token')) return json({ error: 'invalid_grant' }, 400);
        return json({
          access_token: 'access-2',
          refresh_token: 'refresh-secret-plaintext',
          Key: serverFx.wrappedUserKey,
          Kdf: serverFx.kdf.kdf,
          KdfIterations: serverFx.kdf.iterations,
        });
      }
      if (url.endsWith('/api/sync')) {
        if (b.fail.localSet) throw new Error('offline');
        return json({ ciphers: [{ id: 'c1', type: 1, name: serverFx.cipherName, login: {} }] });
      }
      return json({}, 404);
    };

    const ctrl = createBackgroundController(b.ext, fetchImpl, { fastCheckMs: 30 });
    okState(await ctrl.handleMessage({
      type: 'connect', serverUrl: SERVER, email: EMAIL, masterPassword: PW1, stayDuration: '12h',
    }));
    await ctrl.handleMessage({ type: 'lock' });

    serverFx = newFx;
    failUnlock = true;
    b.fail.localSet = true;
    okState(await ctrl.handleMessage({ type: 'unlock', masterPassword: PW2, stayDuration: '4h' }));

    const u = b.session.get('unsaved');
    assert.ok(u, 'expected unsaved record in storage.session');
    assert.deepEqual(Object.keys(u).sort(), ['account', 'deviceId', 'epoch', 'prefs']);
    // Kept value is exactly the encrypted StoredAccount record that would have gone to disk.
    assert.deepEqual(Object.keys(u.account).sort(), [
      'deviceId',
      'email',
      'encryptedRefreshToken',
      'kdf',
      'serverUrl',
      'wrappedUserKey',
    ]);
    assert.equal(u.account.wrappedUserKey, newFx.wrappedUserKey);
    assert.deepEqual(u.account.kdf, newFx.kdf);
    assert.deepEqual(u.prefs, { stayDuration: '4h', theme: null });
    const serialized = JSON.stringify(u);
    assert.ok(!serialized.includes(PW2));
    assert.ok(!serialized.includes('refresh-secret-plaintext'));
    assert.ok(!serialized.includes('userKey'));
  });

  it('newer wins for unlock/refresh, failed sync write is not remembered, and Chrome second copy refuses v2: 2', async () => {
    const fx = await makeV2Fixture();
    let releaseRefresh!: () => void;
    const refreshGate = new Promise<void>((r) => { releaseRefresh = r; });
    let serverKeys: Json = fx.keysV1;
    let failUnlock = false;
    let failSyncSave = false;
    let refreshToken = 'refresh-v2';

    const b = makeBrowser('chrome', (items) => {
      if (failUnlock && 'account' in items && 'prefs' in items) {
        failUnlock = false;
        throw new Error('QuotaExceededError');
      }
      if (failSyncSave && 'syncCache' in items) {
        failSyncSave = false;
        throw new Error('QuotaExceededError');
      }
    });

    const fetchImpl: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.endsWith('/prelogin/password')) return json({ kdf: KDF1.kdf, kdfIterations: KDF1.iterations });
      if (url.endsWith('/identity/connect/token')) {
        if (String(init?.body ?? '').includes('refresh_token')) {
          await refreshGate;
          return json({
            access_token: 'access-late',
            refresh_token: refreshToken,
            Key: fx.wrapped1,
            PrivateKey: serverKeys.publicKeyEncryptionKeyPair?.wrappedPrivateKey ?? null,
            AccountKeys: serverKeys,
          });
        }
        return json({
          access_token: 'access-1',
          refresh_token: 'refresh-v1',
          Key: fx.wrapped1,
          PrivateKey: serverKeys.publicKeyEncryptionKeyPair?.wrappedPrivateKey ?? null,
          AccountKeys: serverKeys,
        });
      }
      if (url.endsWith('/api/sync')) {
        return json({
          profile: {
            key: fx.wrapped1,
            privateKey: serverKeys.publicKeyEncryptionKeyPair?.wrappedPrivateKey ?? null,
            accountKeys: serverKeys,
          },
          ciphers: [{ id: 'c1', type: 1, name: fx.cipherName, login: {} }],
        });
      }
      return json({}, 404);
    };

    const ctrl = createBackgroundController(b.ext, fetchImpl, { fastCheckMs: 30 });
    okState(await ctrl.handleMessage({
      type: 'connect', serverUrl: SERVER, email: EMAIL, masterPassword: PW1, stayDuration: '12h',
    }));
    await ctrl.handleMessage({ type: 'sync' });
    await ctrl.handleMessage({ type: 'lock' });

    const beforeRefresh = (b.local.get('account') as StoredAccount).encryptedRefreshToken;
    failUnlock = true;
    failSyncSave = true;
    const u1 = okState(await ctrl.handleMessage({ type: 'unlock', masterPassword: PW1, stayDuration: '4h' }));
    assert.equal(u1.serverNote?.kind, 'problem');

    // Newer stayDuration wins at next unlock while disk is still full.
    await ctrl.handleMessage({ type: 'lock' });
    failUnlock = true;
    b.fail.localSet = true;
    okState(await ctrl.handleMessage({ type: 'unlock', masterPassword: PW1, stayDuration: '7d' }));
    assert.equal(b.session.get('unsaved')?.prefs?.stayDuration, '7d');

    // Newer refreshToken from deferredRefresh beats kept encryptedRefreshToken even when save fails.
    serverKeys = fx.keysV3;
    refreshToken = 'refresh-v3';
    b.fail.localSet = true;
    releaseRefresh();
    await new Promise((r) => setTimeout(r, 80));
    const afterRefreshUnsaved = b.session.get('unsaved');
    assert.ok(afterRefreshUnsaved?.account?.encryptedRefreshToken);
    assert.notEqual(afterRefreshUnsaved.account.encryptedRefreshToken, beforeRefresh);

    // Failed sync write carrying v2: 3 must NOT be remembered in unsaved (stays at older v2: 1),
    // even though checkAgainstSaved already wrote the second copy (nk-v2) with securityVersion 3.
    failSyncSave = false;
    b.fail.localSet = true;
    await ctrl.handleMessage({ type: 'sync' });
    assert.equal(b.session.get('unsaved')?.account?.v2?.securityVersion, 1);
    assert.equal(b.session.get('serverNote')?.kind, 'problem');
    assert.equal(JSON.parse(b.files.get('nk-v2')!).securityVersion, 3);

    // In between, a sync answer with v2: 2 is still refused in Chrome because nk-v2 already says 3.
    serverKeys = fx.keysV2;
    b.fail.localSet = false;
    const refusedMid = okState(await ctrl.handleMessage({ type: 'sync' }));
    assert.equal(refusedMid.serverNote?.kind, 'account');
    assert.equal((b.local.get('account') as StoredAccount).v2?.securityVersion, 1);

    // Next good sync (fresh controller after the session QuotaExceededError cooldown) brings v2: 3
    // together with its vault and stayDuration: '7d', clearing unsaved and the note.
    serverKeys = fx.keysV3;
    const ctrlFinal = createBackgroundController(b.ext, fetchImpl, { fastCheckMs: 30 });
    const finalSync = okState(await ctrlFinal.handleMessage({ type: 'sync' }));
    assert.equal(finalSync.serverNote ?? null, null);
    assert.equal(b.session.get('unsaved'), undefined);
    assert.equal((b.local.get('prefs') as StoredPrefs).stayDuration, '7d');
    assert.equal((b.local.get('account') as StoredAccount).v2?.securityVersion, 3);
  });

  it('drops pending patches on sign-out, different deviceId, or newer disk epoch', async () => {
    const fx = await makeV1Fixture(PW1, KDF1);
    let failUnlock = false;
    const b = makeBrowser('firefox', (items) => {
      if (failUnlock && 'account' in items && 'prefs' in items) {
        failUnlock = false;
        throw new Error('QuotaExceededError');
      }
    });
    const fetchImpl: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.endsWith('/prelogin/password')) return json({ kdf: KDF1.kdf, kdfIterations: KDF1.iterations });
      if (url.endsWith('/identity/connect/token')) {
        if (String(init?.body ?? '').includes('refresh_token')) return json({ error: 'invalid_grant' }, 400);
        return json({ access_token: 'a1', refresh_token: 'r1', Key: fx.wrappedUserKey, Kdf: KDF1.kdf, KdfIterations: KDF1.iterations });
      }
      if (url.endsWith('/api/sync')) return json({ ciphers: [{ id: 'c1', type: 1, name: fx.cipherName, login: {} }] });
      return json({}, 404);
    };

    // Case 1: Sign-out drops unsaved.
    const ctrl = createBackgroundController(b.ext, fetchImpl, { fastCheckMs: 30 });
    okState(await ctrl.handleMessage({ type: 'connect', serverUrl: SERVER, email: EMAIL, masterPassword: PW1, stayDuration: '12h' }));
    await ctrl.handleMessage({ type: 'lock' });
    b.fail.localSet = true;
    await ctrl.handleMessage({ type: 'unlock', masterPassword: PW1, stayDuration: '4h' });
    assert.equal(b.session.get('unsaved')?.prefs?.stayDuration, '4h');
    b.fail.localSet = false;
    okState(await ctrl.handleMessage({ type: 'signOut' }));
    assert.equal(b.session.get('unsaved'), undefined);

    // Case 2: Different deviceId drops pending patch without touching account/prefs.
    okState(await ctrl.handleMessage({ type: 'connect', serverUrl: SERVER, email: EMAIL, masterPassword: PW1, stayDuration: '12h' }));
    const acct = b.local.get('account') as StoredAccount;
    const diskEpoch = b.local.get(LOCAL_EPOCH) as number;
    const ctrl2 = createBackgroundController(b.ext, fetchImpl, { fastCheckMs: 30 });
    b.session.set('unsaved', {
      epoch: diskEpoch,
      deviceId: 'other-device-id',
      prefs: { stayDuration: '7d' },
      account: { kdf: KDF2 },
    });
    const stOther = okState(await ctrl2.handleMessage({ type: 'getState' }));
    assert.equal(stOther.stayDuration, '12h');
    assert.equal((b.local.get('account') as StoredAccount).deviceId, acct.deviceId);
    assert.equal((b.local.get('account') as StoredAccount).kdf.iterations, KDF1.iterations);
    assert.equal(b.session.get('unsaved'), undefined);

    // Case 3: Newer disk epoch drops pending patch without a spurious local.set.
    let localWritesOnDrop = 0;
    const origLocalSet = b.ext.storage.local.set.bind(b.ext.storage.local);
    b.ext.storage.local.set = async (items) => {
      localWritesOnDrop++;
      return origLocalSet(items);
    };
    const ctrl3 = createBackgroundController(b.ext, fetchImpl, { fastCheckMs: 30 });
    b.session.set('unsaved', {
      epoch: diskEpoch - 1,
      deviceId: acct.deviceId,
      prefs: { stayDuration: '7d' },
      account: { kdf: KDF2 },
    });
    const stNewer = okState(await ctrl3.handleMessage({ type: 'getState' }));
    assert.equal(stNewer.stayDuration, '12h');
    assert.equal((b.local.get('account') as StoredAccount).kdf.iterations, KDF1.iterations);
    assert.equal(b.session.get('unsaved'), undefined);
    assert.equal(localWritesOnDrop, 0, 'dropping stale unsaved data must not write storage.local');
    b.ext.storage.local.set = origLocalSet;
  });

  it('refuses a first V2 note when OPFS and disk both fail during unlock, keeps no v2, and still opens the saved vault', async () => {
    const fx = await makeV2Fixture();
    let serverWrapped = fx.wrapped1;
    let refreshWorks = false;
    const b = makeBrowser('chrome');
    const fetchImpl: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.endsWith('/prelogin/password')) return json({ kdf: KDF1.kdf, kdfIterations: KDF1.iterations });
      if (url.endsWith('/identity/connect/token')) {
        if (String(init?.body ?? '').includes('refresh_token')) {
          return refreshWorks
            ? json({ access_token: 'a2', refresh_token: 'r2' })
            : json({ error: 'invalid_grant' }, 400);
        }
        return json({
          access_token: 'a1',
          refresh_token: 'r1',
          Key: serverWrapped,
          PrivateKey: fx.keysV1.publicKeyEncryptionKeyPair.wrappedPrivateKey,
          AccountKeys: fx.keysV1,
        });
      }
      if (url.endsWith('/api/sync')) {
        return json({
          profile: {
            key: serverWrapped,
            privateKey: fx.keysV1.publicKeyEncryptionKeyPair.wrappedPrivateKey,
            accountKeys: fx.keysV1,
          },
          ciphers: [{ id: 'c1', type: 1, name: fx.cipherName, login: {} }],
        });
      }
      return json({}, 404);
    };

    const ctrl = createBackgroundController(b.ext, fetchImpl, { fastCheckMs: 30 });
    okState(await ctrl.handleMessage({ type: 'connect', serverUrl: SERVER, email: EMAIL, masterPassword: PW1, stayDuration: '12h' }));
    await ctrl.handleMessage({ type: 'sync' });
    const acct = b.local.get('account') as StoredAccount;

    // Strip both copies of v2 so the next unlock tries to store the first V2 note,
    // and fail both OPFS and storage.local writes at once.
    b.local.set('account', { ...acct, v2: undefined });
    b.files.delete('nk-v2');
    await ctrl.handleMessage({ type: 'lock' });
    b.session.clear();
    serverWrapped = fx.wrapped2;
    refreshWorks = false;
    b.fail.opfsWrite = 'nk-v2';
    b.fail.localSet = true;

    const ctrl2 = createBackgroundController(b.ext, fetchImpl, { fastCheckMs: 30 });
    const refused = await ctrl2.handleMessage({ type: 'unlock', masterPassword: PW2, stayDuration: '4h' });
    assert.equal(refused.ok, false);
    assert.match(refused.ok ? '' : refused.error, /couldn’t save.*old master password/);
    assert.equal((b.local.get('account') as StoredAccount).v2, undefined);
    assert.equal(b.session.get('unsaved')?.account?.v2, undefined);
    assert.equal(b.files.get('nk-v2'), undefined);

    // The saved vault still opens if the matching password fits, with the right note and no v2 kept.
    serverWrapped = fx.wrapped1;
    const opened = okState(await ctrl2.handleMessage({ type: 'unlock', masterPassword: PW1, stayDuration: '4h' }));
    assert.deepEqual(opened.items.map((i) => i.name), ['Bank']);
    assert.equal(opened.serverNote?.kind, 'problem');
    assert.match(opened.serverNote?.kind === 'problem' ? opened.serverNote.message : '', /couldn’t save/);
    assert.equal((b.local.get('account') as StoredAccount).v2, undefined);
    assert.equal(b.session.get('unsaved')?.account?.v2, undefined);
    assert.equal(b.files.get('nk-v2'), undefined);
  });

  it('savePrefs with remember = false shows its error and does not come back later by itself', async () => {
    const fx = await makeV1Fixture(PW1, KDF1);
    const b = makeBrowser('firefox');
    const fetchImpl: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.endsWith('/prelogin/password')) return json({ kdf: KDF1.kdf, kdfIterations: KDF1.iterations });
      if (url.endsWith('/identity/connect/token')) {
        if (String(init?.body ?? '').includes('refresh_token')) return json({ access_token: 'a2', refresh_token: 'r2' });
        return json({ access_token: 'a1', refresh_token: 'r1', Key: fx.wrappedUserKey, Kdf: KDF1.kdf, KdfIterations: KDF1.iterations });
      }
      if (url.endsWith('/api/sync')) return json({ ciphers: [{ id: 'c1', type: 1, name: fx.cipherName, login: {} }] });
      return json({}, 404);
    };

    const ctrl = createBackgroundController(b.ext, fetchImpl, { fastCheckMs: 30 });
    okState(await ctrl.handleMessage({ type: 'connect', serverUrl: SERVER, email: EMAIL, masterPassword: PW1, stayDuration: '12h' }));

    b.fail.localSet = true;
    const themeRes = await ctrl.handleMessage({ type: 'setTheme', theme: 'dark' });
    assert.equal(themeRes.ok, false);
    assert.equal(b.session.get('unsaved'), undefined);
    assert.equal((b.local.get('prefs') as StoredPrefs).theme, null);

    const stayRes = await ctrl.handleMessage({ type: 'setStayDuration', stayDuration: '7d' });
    assert.equal(stayRes.ok, false);
    assert.equal(b.session.get('unsaved'), undefined);
    assert.equal((b.local.get('prefs') as StoredPrefs).stayDuration, '12h');

    // Once disk space returns, neither failed setting comes back by itself.
    b.fail.localSet = false;
    const st = okState(await ctrl.handleMessage({ type: 'getState' }));
    assert.equal(st.theme, null);
    assert.equal(st.stayDuration, '12h');
    assert.equal((b.local.get('prefs') as StoredPrefs).theme, null);
    assert.equal((b.local.get('prefs') as StoredPrefs).stayDuration, '12h');
  });

  it('keeps safety note (kind: account) over disk note and later errors while unsaved, then saves on next sync', async () => {
    const fx = await makeV2Fixture();
    let failUnlock = false;
    let releaseRefresh!: () => void;
    const refreshGate = new Promise<void>((r) => { releaseRefresh = r; });
    let refreshMode: 'hang-error' | 'fail' = 'fail';
    let serverKeys: Json = fx.keysV1;

    const b = makeBrowser('firefox', (items) => {
      if (failUnlock && 'account' in items && 'prefs' in items) {
        failUnlock = false;
        throw new Error('QuotaExceededError');
      }
    });
    const fetchImpl: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.endsWith('/prelogin/password')) return json({ kdf: KDF1.kdf, kdfIterations: KDF1.iterations });
      if (url.endsWith('/identity/connect/token')) {
        if (String(init?.body ?? '').includes('refresh_token')) {
          if (refreshMode === 'hang-error') {
            await refreshGate;
            return json({ error: 'server_error' }, 500);
          }
          return json({ error: 'invalid_grant' }, 400);
        }
        return json({
          access_token: 'access-1',
          refresh_token: 'refresh-1',
          Key: fx.wrapped1,
          PrivateKey: serverKeys.publicKeyEncryptionKeyPair?.wrappedPrivateKey ?? null,
          AccountKeys: serverKeys,
        });
      }
      if (url.endsWith('/api/sync')) {
        return json({
          profile: {
            key: fx.wrapped1,
            privateKey: serverKeys.publicKeyEncryptionKeyPair?.wrappedPrivateKey ?? null,
            accountKeys: serverKeys,
          },
          ciphers: [{ id: 'c1', type: 1, name: fx.cipherName, login: {} }],
        });
      }
      return json({}, 404);
    };

    const ctrl = createBackgroundController(b.ext, fetchImpl, { fastCheckMs: 30 });
    okState(await ctrl.handleMessage({ type: 'connect', serverUrl: SERVER, email: EMAIL, masterPassword: PW1, stayDuration: '12h' }));
    await ctrl.handleMessage({ type: 'sync' });
    await ctrl.handleMessage({ type: 'lock' });

    // Refused downgraded sign-in + full disk: safety note wins over disk note, unsaved stayDuration is kept.
    serverKeys = fx.downgraded;
    refreshMode = 'fail';
    b.fail.localSet = true;
    const u = okState(await ctrl.handleMessage({ type: 'unlock', masterPassword: PW1, stayDuration: '4h' }));
    assert.equal(u.serverNote?.kind, 'account');
    assert.equal(b.session.get('unsaved')?.prefs?.stayDuration, '4h');
    assert.equal((b.local.get('prefs') as StoredPrefs).stayDuration, '12h');

    // A later deferredRefresh ServerError while safety note is showing and data is unsaved must NOT overwrite it.
    await ctrl.handleMessage({ type: 'lock' });
    refreshMode = 'hang-error';
    const u2 = okState(await ctrl.handleMessage({ type: 'unlock', masterPassword: PW1, stayDuration: '4h' }));
    b.session.set('serverNote', u.serverNote);
    releaseRefresh();
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(u2.stayDuration, '4h');
    assert.equal(b.session.get('serverNote')?.kind, 'account');
    assert.equal(b.session.get('unsaved')?.prefs?.stayDuration, '4h');

    // Next good sync with valid keys saves the unsaved stayDuration to disk.
    serverKeys = fx.keysV1;
    refreshMode = 'fail';
    b.fail.localSet = false;
    await ctrl.handleMessage({ type: 'lock' });
    const u3 = okState(await ctrl.handleMessage({ type: 'unlock', masterPassword: PW1, stayDuration: '4h' }));
    assert.equal(u3.serverNote ?? null, null);
    assert.equal((b.local.get('prefs') as StoredPrefs).stayDuration, '4h');
    assert.equal(b.session.get('unsaved'), undefined);
  });

  it('strips dead pending encryptedRefreshToken when deferredRefresh gets SessionEndedError', async () => {
    const fx = await makeV1Fixture(PW1, KDF1);
    let releaseRefresh!: () => void;
    const refreshGate = new Promise<void>((r) => { releaseRefresh = r; });
    let failUnlock = false;

    const b = makeBrowser('firefox', (items) => {
      if (failUnlock && 'account' in items && 'prefs' in items) {
        failUnlock = false;
        throw new Error('QuotaExceededError');
      }
    });
    const fetchImpl: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.endsWith('/prelogin/password')) return json({ kdf: KDF1.kdf, kdfIterations: KDF1.iterations });
      if (url.endsWith('/identity/connect/token')) {
        if (String(init?.body ?? '').includes('refresh_token')) {
          await refreshGate;
          return json({ error: 'invalid_grant' }, 400);
        }
        return json({ access_token: 'a1', refresh_token: 'r1', Key: fx.wrappedUserKey, Kdf: KDF1.kdf, KdfIterations: KDF1.iterations });
      }
      if (url.endsWith('/api/sync')) return json({ ciphers: [{ id: 'c1', type: 1, name: fx.cipherName, login: {} }] });
      return json({}, 404);
    };

    const ctrl = createBackgroundController(b.ext, fetchImpl, { fastCheckMs: 30 });
    okState(await ctrl.handleMessage({ type: 'connect', serverUrl: SERVER, email: EMAIL, masterPassword: PW1, stayDuration: '12h' }));
    await ctrl.handleMessage({ type: 'sync' });
    await ctrl.handleMessage({ type: 'lock' });

    // Seed a complete StoredAccount with a real encryptedRefreshToken + stayDuration before unlock
    // so deferredRefresh runs with that token and gets SessionEndedError.
    const acct = b.local.get('account') as StoredAccount;
    const diskEpoch = b.local.get(LOCAL_EPOCH) as number;
    const seededToken = acct.encryptedRefreshToken!;
    assert.ok(seededToken);
    b.session.set('unsaved', {
      epoch: diskEpoch,
      deviceId: acct.deviceId,
      account: { ...acct },
      prefs: { stayDuration: '4h', theme: null },
    });
    const ctrl2 = createBackgroundController(b.ext, fetchImpl, { fastCheckMs: 30 });
    failUnlock = true;
    b.fail.localSet = true;
    okState(await ctrl2.handleMessage({ type: 'unlock', masterPassword: PW1, stayDuration: '4h' }));
    assert.equal(b.session.get('unsaved')?.account?.encryptedRefreshToken, seededToken);

    releaseRefresh();
    await new Promise((r) => setTimeout(r, 80));

    const after = b.session.get('unsaved');
    assert.equal(after?.account?.encryptedRefreshToken, null);
    assert.equal(after?.prefs?.stayDuration, '4h');
    // When disk accepts writes again, the dead token is null on disk too and unsaved clears.
    b.fail.localSet = false;
    await ctrl2.handleMessage({ type: 'getState' });
    assert.equal((b.local.get('account') as StoredAccount).encryptedRefreshToken, null);
    assert.equal(b.session.get('unsaved'), undefined);
  });

  it('replaces safety note with derived disk note after verified sync when prefs remain kept', async () => {
    const fx = await makeV2Fixture();
    let serverKeys: Json = fx.keysV1;
    let refreshWorks = false;
    let failPrefsOnly = false;
    const b = makeBrowser('firefox', (items) => {
      if (failPrefsOnly && 'prefs' in items) {
        throw new Error('QuotaExceededError');
      }
    });
    const fetchImpl: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.endsWith('/prelogin/password')) return json({ kdf: KDF1.kdf, kdfIterations: KDF1.iterations });
      if (url.endsWith('/identity/connect/token')) {
        if (String(init?.body ?? '').includes('refresh_token')) {
          return refreshWorks
            ? json({ access_token: 'access-2', refresh_token: 'refresh-2' })
            : json({ error: 'invalid_grant' }, 400);
        }
        return json({
          access_token: 'access-1',
          refresh_token: 'refresh-1',
          Key: fx.wrapped1,
          PrivateKey: serverKeys.publicKeyEncryptionKeyPair?.wrappedPrivateKey ?? null,
          AccountKeys: serverKeys,
        });
      }
      if (url.endsWith('/api/sync')) {
        return json({
          profile: {
            key: fx.wrapped1,
            privateKey: serverKeys.publicKeyEncryptionKeyPair?.wrappedPrivateKey ?? null,
            accountKeys: serverKeys,
          },
          ciphers: [{ id: 'c1', type: 1, name: fx.cipherName, login: {} }],
        });
      }
      return json({}, 404);
    };

    const ctrl = createBackgroundController(b.ext, fetchImpl, { fastCheckMs: 30 });
    okState(await ctrl.handleMessage({ type: 'connect', serverUrl: SERVER, email: EMAIL, masterPassword: PW1, stayDuration: '12h' }));
    await ctrl.handleMessage({ type: 'sync' });
    await ctrl.handleMessage({ type: 'lock' });

    // Unlock with refresh succeeding (keeping accessToken) while sync returns downgraded keys
    // and prefs writes fail: safety note is set and unsaved.prefs stays kept.
    serverKeys = fx.downgraded;
    refreshWorks = true;
    failPrefsOnly = true;
    const u = okState(await ctrl.handleMessage({ type: 'unlock', masterPassword: PW1, stayDuration: '4h' }));
    assert.equal(u.serverNote?.kind, 'account');
    assert.equal(b.session.get('unsaved')?.prefs?.stayDuration, '4h');

    // Verified sync succeeds (writes syncCache + account without prefs) while prefs stay unsaved:
    // the safety note must clear and become the derived disk note (kind: 'problem'), not stay 'account'.
    serverKeys = fx.keysV1;
    const afterSync = okState(await ctrl.handleMessage({ type: 'sync' }));
    assert.equal(afterSync.serverNote?.kind, 'problem', 'verified sync must clear kind: account even while prefs stay kept');
    assert.equal(b.session.get('serverNote'), undefined, 'derived disk note must not be stored in SESSION_NOTE');
    assert.equal(b.session.get('unsaved')?.prefs?.stayDuration, '4h');
  });

  it('derives unlock disk note so freeing disk offline clears it, while a failed sync disk note stays until sync succeeds', async () => {
    const fx = await makeV1Fixture(PW1, KDF1);
    let failSyncSave = false;
    let offline = false;
    let refreshWorks = false;
    const b = makeBrowser('firefox', (items) => {
      if (failSyncSave && 'syncCache' in items) throw new Error('QuotaExceededError');
    });
    const fetchImpl: typeof fetch = async (input, init) => {
      if (offline) throw new TypeError('Failed to fetch');
      const url = String(input);
      if (url.endsWith('/prelogin/password')) return json({ kdf: KDF1.kdf, kdfIterations: KDF1.iterations });
      if (url.endsWith('/identity/connect/token')) {
        if (String(init?.body ?? '').includes('refresh_token')) {
          return refreshWorks
            ? json({ access_token: 'a2', refresh_token: 'r2' })
            : json({ error: 'invalid_grant' }, 400);
        }
        return json({ access_token: 'a1', refresh_token: 'r1', Key: fx.wrappedUserKey, Kdf: KDF1.kdf, KdfIterations: KDF1.iterations });
      }
      if (url.endsWith('/api/sync')) return json({ ciphers: [{ id: 'c1', type: 1, name: fx.cipherName, login: {} }] });
      return json({}, 404);
    };

    const ctrl = createBackgroundController(b.ext, fetchImpl, { fastCheckMs: 30 });
    okState(await ctrl.handleMessage({ type: 'connect', serverUrl: SERVER, email: EMAIL, masterPassword: PW1, stayDuration: '12h' }));
    await ctrl.handleMessage({ type: 'sync' });
    await ctrl.handleMessage({ type: 'lock' });

    // Case A: Failed unlock save while offline -> derived disk note clears on getState once disk is freed.
    b.fail.localSet = true;
    offline = true;
    const u = okState(await ctrl.handleMessage({ type: 'unlock', masterPassword: PW1, stayDuration: '4h' }));
    assert.equal(u.serverNote?.kind, 'problem');
    assert.equal(b.session.get('unsaved')?.prefs?.stayDuration, '4h');
    assert.equal(b.session.get('serverNote') ?? null, null, 'kept unlock disk note must be derived, not stored');

    b.fail.localSet = false;
    const freed = okState(await ctrl.handleMessage({ type: 'getState' }));
    assert.equal(freed.serverNote ?? null, null, 'derived disk note must clear offline when getState flushes unsaved');
    assert.equal((b.local.get('prefs') as StoredPrefs).stayDuration, '4h');
    assert.equal(b.session.get('unsaved'), undefined);

    // Case B: Failed sync's own disk note stays in SESSION_NOTE offline until a sync succeeds.
    offline = false;
    refreshWorks = true;
    failSyncSave = true;
    const badSync = okState(await ctrl.handleMessage({ type: 'sync' }));
    assert.equal(badSync.serverNote?.kind, 'problem');
    assert.equal(b.session.get('serverNote')?.kind, 'problem');

    failSyncSave = false;
    offline = true;
    const stillThere = okState(await ctrl.handleMessage({ type: 'getState' }));
    assert.equal(stillThere.serverNote?.kind, 'problem', 'failed sync disk note must stay until a sync succeeds');

    offline = false;
    const goodSync = okState(await ctrl.handleMessage({ type: 'sync' }));
    assert.equal(goodSync.serverNote ?? null, null);
  });

  it('resetLocal on Firefox never writes erased account or prefs back into storage.session[SESSION_UNSAVED]', async () => {
    const fx = await makeV1Fixture(PW1, KDF1);
    const b = makeBrowser('firefox');
    const fetchImpl: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.endsWith('/prelogin/password')) return json({ kdf: KDF1.kdf, kdfIterations: KDF1.iterations });
      if (url.endsWith('/identity/connect/token')) {
        if (String(init?.body ?? '').includes('refresh_token')) return json({ error: 'invalid_grant' }, 400);
        return json({ access_token: 'a1', refresh_token: 'r1', Key: fx.wrappedUserKey, Kdf: KDF1.kdf, KdfIterations: KDF1.iterations });
      }
      if (url.endsWith('/api/sync')) return json({ ciphers: [{ id: 'c1', type: 1, name: fx.cipherName, login: {} }] });
      return json({}, 404);
    };

    const ctrl = createBackgroundController(b.ext, fetchImpl, { fastCheckMs: 30 });
    okState(await ctrl.handleMessage({ type: 'connect', serverUrl: SERVER, email: EMAIL, masterPassword: PW1, stayDuration: '12h' }));
    await ctrl.handleMessage({ type: 'lock' });

    b.fail.localSet = true;
    await ctrl.handleMessage({ type: 'unlock', masterPassword: PW1, stayDuration: '4h' });
    assert.ok(b.session.get('unsaved')?.account);
    assert.ok(b.session.get('unsaved')?.prefs);

    const leakedDuringReset: unknown[] = [];
    const origSessionSet = b.ext.storage.session.set.bind(b.ext.storage.session);
    b.ext.storage.session.set = async (items) => {
      const u = items.unsaved as Record<string, unknown> | undefined;
      if (u && ('account' in u || 'prefs' in u)) leakedDuringReset.push(structuredClone(u));
      return origSessionSet(items);
    };

    b.fail.localSet = false;
    const resetRes = await ctrl.handleMessage({ type: 'resetLocal' });
    assert.equal(resetRes.ok, true);
    assert.deepEqual(leakedDuringReset, [], 'resetLocal must never write account/prefs back into storage.session');
    assert.equal(b.session.get('unsaved'), undefined);
  });

  it('Chrome same-SW explicit sync heals and flushes unsaved unlock changes after disk is freed', async () => {
    const oldFx = await makeV1Fixture(PW1, KDF1);
    const newFx = await makeV1Fixture(PW2, KDF2);
    let serverFx = oldFx;
    const b = makeBrowser('chrome');
    const fetchImpl: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.endsWith('/prelogin/password')) return json({ kdf: serverFx.kdf.kdf, kdfIterations: serverFx.kdf.iterations });
      if (url.endsWith('/identity/connect/token')) {
        if (String(init?.body ?? '').includes('refresh_token')) return json({ error: 'invalid_grant' }, 400);
        return json({
          access_token: 'access-2',
          refresh_token: 'refresh-2',
          Key: serverFx.wrappedUserKey,
          Kdf: serverFx.kdf.kdf,
          KdfIterations: serverFx.kdf.iterations,
        });
      }
      if (url.endsWith('/api/sync')) {
        return json({ ciphers: [{ id: 'c1', type: 1, name: serverFx.cipherName, login: {} }] });
      }
      return json({}, 404);
    };

    const ctrl = createBackgroundController(b.ext, fetchImpl, { fastCheckMs: 30 });
    okState(await ctrl.handleMessage({ type: 'connect', serverUrl: SERVER, email: EMAIL, masterPassword: PW1, stayDuration: '12h' }));
    await ctrl.handleMessage({ type: 'lock' });

    // Password changed on server; disk is full during unlock (sets damagedThisSession = true in Chrome).
    serverFx = newFx;
    b.fail.localSet = true;
    const unlocked = okState(await ctrl.handleMessage({ type: 'unlock', masterPassword: PW2, stayDuration: '4h' }));
    assert.equal(unlocked.serverNote?.kind, 'problem');
    assert.ok(b.session.get('unsaved')?.account);
    assert.equal(b.session.get('unsaved')?.prefs?.stayDuration, '4h');

    // Free disk and trigger Sync in the SAME service worker (no restart).
    // Prove the full OPFS backup -> clear() -> restore -> verify flow actually ran before nk-clean.
    const healEvents: string[] = [];
    const origClear = b.ext.storage.local.clear.bind(b.ext.storage.local);
    b.ext.storage.local.clear = async () => {
      healEvents.push('clear');
      return origClear();
    };
    b.fail.localSet = false;
    const synced = okState(await ctrl.handleMessage({ type: 'sync' }));
    assert.ok(healEvents.includes('clear'), 'forced heal must run full storage.local.clear() + restore, not short-circuit to markClean');
    assert.ok(b.files.has('nk-clean'), 'nk-clean must be recreated after full heal');
    assert.equal(synced.serverNote ?? null, null, 'explicit sync must heal and clear warning after disk is freed');
    assert.equal(b.session.get('unsaved'), undefined, 'SESSION_UNSAVED must be flushed and cleared');
    assert.equal((b.local.get('prefs') as StoredPrefs).stayDuration, '4h');
    assert.equal((b.local.get('account') as StoredAccount).wrappedUserKey, newFx.wrappedUserKey);
  });

  it('forced heal after opfsGen > localGen rollback never downgrades nk-gen on failed probe and runs clear() on recovery', async () => {
    const b = makeBrowser('chrome');
    b.local.set('storageGen', 3);
    b.local.set('stateEpoch', 1);
    b.files.set('nk-gen', '8');
    // nk-clean absent, opfsGen (8) > localGen (3).
    const healer = createStorageHealer(b.ext);
    await healer.prepareRead();
    assert.equal(await healer.checkNeedsHeal(3), true);
    await healer.markDamaged(); // sets damagedThisSession = true before heal runs

    let clearCalls = 0;
    const origClear = b.ext.storage.local.clear.bind(b.ext.storage.local);
    b.ext.storage.local.clear = async () => {
      clearCalls += 1;
      return origClear();
    };

    // While storage.local still rejects writes, forced heal fails closed without clearing or downgrading nk-gen.
    b.fail.localSet = true;
    const failed = await healer.healNow({ gen: 3, epoch: 1, deviceId: null }, { force: true });
    assert.equal(failed, false);
    assert.equal(clearCalls, 0, 'probe failure must not call clear()');
    assert.equal(b.files.has('nk-clean'), false, 'nk-clean must stay absent when probe fails');
    assert.equal(b.files.get('nk-gen'), '8', 'nk-gen must not be downgraded');

    // Wait past the 1s write cooldown, allow writes, and force heal: must run full clear() + restore before nk-clean.
    await new Promise((r) => setTimeout(r, 1050));
    b.fail.localSet = false;
    const healed = await healer.healNow({ gen: 3, epoch: 1, deviceId: null }, { force: true });
    assert.equal(healed, true);
    assert.equal(clearCalls, 1, 'forced heal must run full storage.local.clear() + restore before recreating nk-clean');
    assert.equal(b.files.has('nk-clean'), true);
  });

  it('formatUntilLabel uses the actual lockAt clock time when shortening from browser on a full disk', () => {
    const t0 = new Date('2026-12-29T10:00:00Z').getTime();
    assert.equal(formatUntilLabel('browser', null, t0), 'the browser closes');
    const label = formatUntilLabel('browser', t0 + 4 * 3600 * 1000, t0);
    assert.notEqual(label, 'the browser closes');
    assert.match(label, /\d{2}:\d{2}/);
  });

  it('shortening stayDuration on full disk keeps shorter lockAt for this unlock while keeping saved stayDuration at 12h', async () => {
    const fx = await makeV1Fixture(PW1, KDF1);
    const b = makeBrowser('firefox');
    const fetchImpl: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.endsWith('/prelogin/password')) return json({ kdf: KDF1.kdf, kdfIterations: KDF1.iterations });
      if (url.endsWith('/identity/connect/token')) {
        if (String(init?.body ?? '').includes('refresh_token')) return json({ access_token: 'a2', refresh_token: 'r2' });
        return json({ access_token: 'a1', refresh_token: 'r1', Key: fx.wrappedUserKey, Kdf: KDF1.kdf, KdfIterations: KDF1.iterations });
      }
      if (url.endsWith('/api/sync')) return json({ ciphers: [{ id: 'c1', type: 1, name: fx.cipherName, login: {} }] });
      return json({}, 404);
    };

    const ctrl = createBackgroundController(b.ext, fetchImpl, { fastCheckMs: 30 });
    const connected = okState(await ctrl.handleMessage({ type: 'connect', serverUrl: SERVER, email: EMAIL, masterPassword: PW1, stayDuration: '12h' }));
    const lockAt12h = connected.lockAt!;
    assert.ok(lockAt12h > 0);

    b.fail.localSet = true;
    const res = await ctrl.handleMessage({ type: 'setStayDuration', stayDuration: '4h' });
    assert.equal(res.ok, false);
    assert.match(res.ok ? '' : res.error, /this unlock.*didn’t change/i);
    assert.equal(res.ok ? undefined : res.state?.stayDuration, '12h', 'UI stayDuration must stay at saved 12h');
    assert.ok((res.ok ? Infinity : res.state?.lockAt ?? Infinity) < lockAt12h, 'active lockAt must still be shortened for safety');
    assert.equal((b.local.get('prefs') as StoredPrefs).stayDuration, '12h');
    assert.equal(b.session.get('unsaved'), undefined);

    // Once disk frees, getState still shows 12h (does not flip to 4h later).
    b.fail.localSet = false;
    const later = okState(await ctrl.handleMessage({ type: 'getState' }));
    assert.equal(later.stayDuration, '12h');
    assert.equal((b.local.get('prefs') as StoredPrefs).stayDuration, '12h');
  });
});
