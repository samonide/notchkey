import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  bytesToBase64,
  randomBytes,
  toArrayBuffer,
  utf8ToBytes,
} from '../src/crypto/bytes.js';
import { encryptV1 } from '../src/crypto/enc-v1.js';
import { deriveMasterKey, hashMasterPassword, stretchMasterKey } from '../src/crypto/kdf.js';
import { SharedLoginError, SharedLogins } from '../src/crypto/org-keys.js';
import type { RawCipher, UnwrappedUserKey } from '../src/crypto/vault.js';
import { createBackgroundController } from '../src/background/controller.js';
import { BackgroundCoreIndex } from '../src/background/core-index.js';
import { decryptRecentList } from '../src/background/recent.js';
import { LOCAL_ACCOUNT, LOCAL_RECENT, LOCAL_SYNC_CACHE } from '../src/platform/storage-keys.js';
import type { WebExtApi } from '../src/platform/ext.js';
import type { BgRequest, BgResponse } from '../src/types/messages.js';
import type { StoredAccount, StoredSyncCache } from '../src/types/vault.js';

const SERVER = 'https://vault.example.test';
const EMAIL = 'race@example.test';
const PASSWORD = 'correct-horse-battery-staple';
const SHARED_PW = 'org-secret-race-42';
const SHARED_TOTP = 'JBSWY3DPEHPK3PXP';
const KDF = { kdf: 0 as const, iterations: 600_000 };

const enc = (text: string, key: Uint8Array) => encryptV1(utf8ToBytes(text), key);

function deferred<T = void>() {
  let resolve!: (value: T | PromiseLike<T>) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

async function rsaPair() {
  const pair = await crypto.subtle.generateKey(
    {
      name: 'RSA-OAEP',
      modulusLength: 2048,
      publicExponent: Uint8Array.of(1, 0, 1),
      hash: 'SHA-1',
    },
    true,
    ['encrypt', 'decrypt'],
  );
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
  return { publicKey: pair.publicKey, pkcs8 };
}

async function wrapOrgKey(publicKey: CryptoKey, orgKey: Uint8Array): Promise<string> {
  const ct = await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, publicKey, toArrayBuffer(orgKey));
  return `4.${bytesToBase64(new Uint8Array(ct))}`;
}

async function makeV1AccountData(email = EMAIL) {
  const masterKey = await deriveMasterKey(PASSWORD, email, KDF);
  const stretched = await stretchMasterKey(masterKey);
  const passwordHash = await hashMasterPassword(masterKey, PASSWORD);
  const rawUserKey = randomBytes(64);
  const wrappedUserKey = await encryptV1(rawUserKey, stretched);
  const userKey: UnwrappedUserKey = { version: 1, rawKey: rawUserKey };
  return { passwordHash, wrappedUserKey, userKey };
}

async function makeSharedLoginCipher(opts: {
  id: string;
  orgId: string;
  orgKey: Uint8Array;
  name: string;
  username: string;
  password: string;
  uri?: string;
  totp?: string;
  viewPassword?: boolean | null | unknown;
  reprompt?: number;
}): Promise<RawCipher> {
  const itemKey = randomBytes(64);
  const wrappedItemKey = await encryptV1(itemKey, opts.orgKey);
  const uris = [];
  if (opts.uri) {
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', toArrayBuffer(utf8ToBytes(opts.uri))));
    uris.push({
      uri: await enc(opts.uri, itemKey),
      uriChecksum: await enc(bytesToBase64(digest), itemKey),
      match: 0,
    });
  }
  return {
    id: opts.id,
    type: 1,
    organizationId: opts.orgId,
    key: wrappedItemKey,
    name: await enc(opts.name, itemKey),
    notes: await enc('notes', itemKey),
    fields: [],
    reprompt: opts.reprompt ?? 0,
    ...(opts.viewPassword !== undefined ? { viewPassword: opts.viewPassword as boolean | null } : {}),
    login: {
      username: await enc(opts.username, itemKey),
      password: await enc(opts.password, itemKey),
      ...(opts.totp ? { totp: await enc(opts.totp, itemKey) } : {}),
      uris,
    },
  };
}

function makeMockExt(local = new Map<string, unknown>(), session = new Map<string, unknown>()) {
  const makeArea = (map: Map<string, unknown>) => ({
    async get(keys?: string | string[] | Record<string, unknown> | null) {
      const out: Record<string, unknown> = {};
      if (keys === undefined || keys === null) {
        for (const [k, v] of map.entries()) out[k] = structuredClone(v);
        return out;
      }
      if (typeof keys === 'string') {
        if (map.has(keys)) out[keys] = structuredClone(map.get(keys));
        return out;
      }
      if (Array.isArray(keys)) {
        for (const k of keys) {
          if (map.has(k)) out[k] = structuredClone(map.get(k));
        }
        return out;
      }
      for (const [k, def] of Object.entries(keys)) {
        out[k] = map.has(k) ? structuredClone(map.get(k)) : def;
      }
      return out;
    },
    async set(items: Record<string, unknown>) {
      for (const [k, v] of Object.entries(items)) map.set(k, structuredClone(v));
    },
    async remove(keys: string | string[]) {
      const arr = Array.isArray(keys) ? keys : [keys];
      for (const k of arr) map.delete(k);
    },
    async clear() {
      map.clear();
    },
    async setAccessLevel() {},
  });

  const ext: WebExtApi = {
    storage: { local: makeArea(local), session: makeArea(session) },
    alarms: { create: async () => {}, clear: async () => true, onAlarm: { addListener: () => {} } },
    runtime: {
      getURL: (p: string) => `chrome-extension://test/${p}`,
      sendMessage: async <T = unknown>() => undefined as T,
      getPlatformInfo: async () => ({ os: 'linux', arch: 'x86-64' }),
      onMessage: { addListener: () => {} },
      onStartup: { addListener: () => {} },
    },
    tabs: { query: async () => [] },
    permissions: { contains: async () => true, request: async () => true },
  };
  return { ext, local, session };
}

function makeFakeFetch(opts: {
  wrappedUserKey: string;
  getSync: () => { profile: Record<string, unknown>; ciphers: unknown[] };
}): typeof fetch {
  return async (input: string | URL | Request) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    if (url.endsWith('/api/accounts/prelogin') || url.endsWith('/identity/accounts/prelogin')) {
      return new Response(JSON.stringify({ kdf: KDF.kdf, kdfIterations: KDF.iterations }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    if (url.endsWith('/identity/connect/token')) {
      return new Response(
        JSON.stringify({ access_token: 'tok-1', refresh_token: 'ref-1', Key: opts.wrappedUserKey }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }
    if (url.endsWith('/api/sync')) {
      return new Response(JSON.stringify(opts.getSync()), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    return new Response('not found', { status: 404 });
  };
}

describe('Shared logins background sync races and strict protection checks', () => {
  it('org-keys.ts rejects odd viewPassword values as unknown-protection (matching controller.ts)', async () => {
    const acct = await makeV1AccountData();
    const rsa = await rsaPair();
    const orgKey = randomBytes(64);
    const profile = {
      privateKey: await encryptV1(rsa.pkcs8, acct.userKey.rawKey),
      organizations: [{ id: 'org-1', name: 'Acme', status: 2, enabled: true, key: await wrapOrgKey(rsa.publicKey, orgKey) }],
    };
    const shared = await SharedLogins.open(profile, acct.userKey, new AbortController().signal);
    const oddCipher = await makeSharedLoginCipher({
      id: 'odd-vp',
      orgId: 'org-1',
      orgKey,
      name: 'Odd VP',
      username: 'u',
      password: SHARED_PW,
      viewPassword: 'true',
    });
    const missingCipher = await makeSharedLoginCipher({
      id: 'missing-vp',
      orgId: 'org-1',
      orgKey,
      name: 'Missing VP',
      username: 'u',
      password: SHARED_PW,
    });

    await assert.rejects(
      () => shared.detail(oddCipher),
      (err: unknown) => err instanceof SharedLoginError && err.problem === 'unknown-protection',
    );
    await assert.rejects(
      () => shared.value(missingCipher, { kind: 'password' }),
      (err: unknown) => err instanceof SharedLoginError && err.problem === 'not-allowed',
    );
    shared.close();
  });

  it('sanitizeSyncProfile narrows odd org fields so org stays closed (never open)', async () => {
    const acct = await makeV1AccountData();
    const rsa = await rsaPair();
    const orgKey = randomBytes(64);
    const syncState = {
      profile: {
        privateKey: await encryptV1(rsa.pkcs8, acct.userKey.rawKey),
        organizations: [
          { id: 'org-odd-status', name: 'OddStatus', status: '2', enabled: true, key: await wrapOrgKey(rsa.publicKey, orgKey) },
          { id: 'org-odd-enabled', name: 'OddEnabled', status: 2, enabled: 'true', key: await wrapOrgKey(rsa.publicKey, orgKey) },
          { id: 'org-odd-key', name: 'OddKey', status: 2, enabled: true, key: 12345 },
        ],
      },
      ciphers: [],
    };
    const { ext, local } = makeMockExt();
    const ctrl = createBackgroundController(ext, makeFakeFetch({ wrappedUserKey: acct.wrappedUserKey, getSync: () => syncState }));
    await ctrl.handleMessage({ type: 'connect', serverUrl: SERVER, email: EMAIL, masterPassword: PASSWORD, stayDuration: '4h' } as BgRequest);
    const synced: BgResponse = await ctrl.handleMessage({ type: 'sync' });
    assert.equal(synced.ok, true);
    if (!synced.ok) return;
    const cache = local.get(LOCAL_SYNC_CACHE) as StoredSyncCache;
    const orgs = cache.profile?.organizations ?? [];
    assert.equal(orgs.find((o) => o.id === 'org-odd-status')?.status, undefined);
    assert.equal(orgs.find((o) => o.id === 'org-odd-enabled')?.enabled, undefined);
    assert.equal(orgs.find((o) => o.id === 'org-odd-key')?.key, undefined);
    assert.ok(synced.state.organizations?.every((o) => o.state === 'closed'));
  });

  it('core-index returns stale (not locked) when SharedLogins throws closed while session is still valid', async () => {
    const acct = await makeV1AccountData();
    const rsa = await rsaPair();
    const orgKey = randomBytes(64);
    const sharedCipher = await makeSharedLoginCipher({
      id: 's-idx',
      orgId: 'org-1',
      orgKey,
      name: 'Idx Login',
      username: 'u',
      password: SHARED_PW,
    });
    const fakeLoader = async () => ({ wasmBytes: new Uint8Array(), pslBytes: new Uint8Array() });
    const coreIndex = new BackgroundCoreIndex(fakeLoader);
    const closedShared = {
      listForCore: async () => {
        throw new SharedLoginError('closed');
      },
    } as unknown as SharedLogins;

    const out = await coreIndex.query({
      sessionGen: 1,
      expectedLockWipeGen: coreIndex.getLockWipeGen(),
      syncKey: 'sync-1',
      loadCiphers: async () => [sharedCipher],
      getSharedLogins: async () => closedShared,
      userKey: acct.userKey,
      isSessionValid: () => true,
      pageUrl: null,
      searchQuery: 'idx',
    });
    assert.equal(out.coreAvailable, false);
    assert.equal(out.reason, 'stale', 'must return stale, not locked, when session is still valid');
  });

  it('core-index excludes closed-org items from search while keeping damaged items in open orgs', async () => {
    const acct = await makeV1AccountData();
    const rsa = await rsaPair();
    const openOrgKey = randomBytes(64);
    const wrappedPrivateKey = await encryptV1(rsa.pkcs8, acct.userKey.rawKey);
    const wrappedOpenKey = await wrapOrgKey(rsa.publicKey, openOrgKey);
    const openMatch = await makeSharedLoginCipher({
      id: 's-open-match',
      orgId: 'org-open',
      orgKey: openOrgKey,
      name: 'Shared Billing',
      username: 'billing@team.test',
      password: SHARED_PW,
    });
    const openDamaged: RawCipher = {
      id: 's-open-damaged',
      type: 1,
      organizationId: 'org-open',
      reprompt: 0,
      viewPassword: true,
      name: '2.bad',
      login: {},
    };
    const closedA: RawCipher = {
      id: 's-closed-a',
      type: 1,
      organizationId: 'org-closed',
      reprompt: 0,
      viewPassword: true,
      name: '2.bad',
      login: {},
    };
    const closedB: RawCipher = {
      id: 's-closed-b',
      type: 1,
      organizationId: 'org-closed',
      reprompt: 0,
      viewPassword: true,
      name: '2.bad',
      login: {},
    };
    const profile = {
      privateKey: wrappedPrivateKey,
      organizations: [
        { id: 'org-open', name: 'Open Org', status: 2, enabled: true, key: wrappedOpenKey },
        { id: 'org-closed', name: 'Closed Org', status: 2, enabled: true, key: '9.bad' },
      ],
    };
    const shared = await SharedLogins.open(profile, acct.userKey, new AbortController().signal);
    const root = path.resolve(process.cwd());
    const wasmBytes = new Uint8Array(fs.readFileSync(path.join(root, 'out', 'core', 'notchkey_core.wasm')));
    const pslBytes = new Uint8Array(fs.readFileSync(path.join(root, 'out', 'core', 'psl.bin')));
    const coreIndex = new BackgroundCoreIndex(async () => ({ wasmBytes, pslBytes }));
    try {
      const searchShared = await coreIndex.query({
        sessionGen: 1,
        expectedLockWipeGen: coreIndex.getLockWipeGen(),
        syncKey: 'sync-closed-filter',
        loadCiphers: async () => [openMatch, closedA, closedB],
        getSharedLogins: async () => shared,
        userKey: acct.userKey,
        isSessionValid: () => true,
        pageUrl: null,
        searchQuery: 'shared',
      });
      assert.equal(searchShared.coreAvailable, true);
      assert.equal(searchShared.totalMatched, 1, 'closed-org placeholders must not count in search total');
      assert.deepEqual(
        searchShared.matches.map((m) => m.id),
        ['s-open-match'],
      );

      const searchDamaged = await coreIndex.query({
        sessionGen: 1,
        expectedLockWipeGen: coreIndex.getLockWipeGen(),
        syncKey: 'sync-open-damaged',
        loadCiphers: async () => [openDamaged, closedA, closedB],
        getSharedLogins: async () => shared,
        userKey: acct.userKey,
        isSessionValid: () => true,
        pageUrl: null,
        searchQuery: 'damaged',
      });
      assert.equal(searchDamaged.coreAvailable, true);
      assert.equal(searchDamaged.totalMatched, 1, 'damaged item in open org stays indexed while closed orgs are omitted');
      assert.deepEqual(
        searchDamaged.matches.map((m) => m.id),
        ['s-open-damaged'],
      );
    } finally {
      coreIndex.wipeAndInvalidate();
      shared.close();
    }
  });

  it('performSync prunes removed/revoked org item IDs from encrypted LOCAL_RECENT on disk', async () => {
    const acct = await makeV1AccountData();
    const rsa = await rsaPair();
    const orgKey = randomBytes(64);
    const wrappedPrivateKey = await encryptV1(rsa.pkcs8, acct.userKey.rawKey);
    const sharedCipher = await makeSharedLoginCipher({
      id: 's-recent-rm',
      orgId: 'org-1',
      orgKey,
      name: 'Temp Shared',
      username: 'temp@team.test',
      password: SHARED_PW,
      viewPassword: true,
    });
    let syncState: { profile: Record<string, unknown>; ciphers: unknown[] } = {
      profile: {
        privateKey: wrappedPrivateKey,
        organizations: [{ id: 'org-1', name: 'Org One', status: 2, enabled: true, key: await wrapOrgKey(rsa.publicKey, orgKey) }],
      },
      ciphers: [sharedCipher],
    };

    const { ext, local } = makeMockExt();
    const ctrl = createBackgroundController(ext, makeFakeFetch({ wrappedUserKey: acct.wrappedUserKey, getSync: () => syncState }));
    await ctrl.handleMessage({ type: 'connect', serverUrl: SERVER, email: EMAIL, masterPassword: PASSWORD, stayDuration: '4h' } as BgRequest);
    await ctrl.handleMessage({ type: 'sync' });
    await ctrl.handleItemMessage({ type: 'recordRecent', itemId: 's-recent-rm' });

    const storedAcct = local.get(LOCAL_ACCOUNT) as StoredAccount;
    const binding = { serverUrl: storedAcct.serverUrl, email: storedAcct.email, deviceId: storedAcct.deviceId };
    const before = await decryptRecentList(local.get(LOCAL_RECENT), acct.userKey, binding);
    assert.equal(before.some((e) => e.id === 's-recent-rm'), true);

    // Sync removes the org & item
    syncState = { profile: { privateKey: wrappedPrivateKey, organizations: [] }, ciphers: [] };
    await ctrl.handleMessage({ type: 'sync' });

    const after = await decryptRecentList(local.get(LOCAL_RECENT), acct.userKey, binding);
    assert.equal(after.some((e) => e.id === 's-recent-rm'), false, 'removed org item ID must be pruned from LOCAL_RECENT on disk');
  });

  it('two calls at once with old and new snapshots — old caller never closes/replaces newer org keys', async () => {
    const acct = await makeV1AccountData();
    const rsa = await rsaPair();
    const orgKeyA = randomBytes(64);
    const orgKeyB = randomBytes(64);
    const wrappedPrivateKey = await encryptV1(rsa.pkcs8, acct.userKey.rawKey);
    const cipherA = await makeSharedLoginCipher({ id: 's-a', orgId: 'org-a', orgKey: orgKeyA, name: 'Org A Secret', username: 'a', password: 'pwA', viewPassword: true });
    const cipherB = await makeSharedLoginCipher({ id: 's-b', orgId: 'org-b', orgKey: orgKeyB, name: 'Org B Secret', username: 'b', password: 'pwB', viewPassword: true });

    let syncState = {
      profile: {
        privateKey: wrappedPrivateKey,
        organizations: [{ id: 'org-a', name: 'Org A', status: 2, enabled: true, key: await wrapOrgKey(rsa.publicKey, orgKeyA) }],
      },
      ciphers: [cipherA],
    };

    const origOpen = SharedLogins.open.bind(SharedLogins);
    const openEntered = deferred();
    const releaseOldOpen = deferred();
    const openedOrgs: string[][] = [];
    let armPause = false;
    let pausedOnce = false;
    let firstOpened: SharedLogins | null = null;
    SharedLogins.open = async (profile, userKey, signal) => {
      const p = profile as { organizations?: Array<{ id: string }> } | null;
      openedOrgs.push((p?.organizations ?? []).map((o) => o.id));
      const result = await origOpen(profile, userKey, signal);
      if (armPause && !pausedOnce) {
        pausedOnce = true;
        firstOpened = result;
        openEntered.resolve();
        await releaseOldOpen.promise;
      }
      return result;
    };

    try {
      const { ext } = makeMockExt();
      const ctrl = createBackgroundController(ext, makeFakeFetch({ wrappedUserKey: acct.wrappedUserKey, getSync: () => syncState }));
      await ctrl.handleMessage({ type: 'connect', serverUrl: SERVER, email: EMAIL, masterPassword: PASSWORD, stayDuration: '4h' } as BgRequest);
      await ctrl.handleMessage({ type: 'sync' });
      const { ext: ext2 } = makeMockExt(
        new Map(Object.entries(await ext.storage.local.get(null))),
        new Map(Object.entries(await ext.storage.session.get(null))),
      );
      const ctrl2 = createBackgroundController(ext2, makeFakeFetch({ wrappedUserKey: acct.wrappedUserKey, getSync: () => syncState }));

      // Start an item detail call that opens Org A and pauses inside SharedLogins.open
      armPause = true;
      const staleCall = ctrl2.handleItemMessage({ type: 'getItemDetail', itemId: 's-a' });
      await openEntered.promise;

      // Sync switches from Org A -> Org B while the old open() is still paused
      syncState = {
        profile: {
          privateKey: wrappedPrivateKey,
          organizations: [{ id: 'org-b', name: 'Org B', status: 2, enabled: true, key: await wrapOrgKey(rsa.publicKey, orgKeyB) }],
        },
        ciphers: [cipherB],
      };
      const synced2 = await ctrl2.handleMessage({ type: 'sync' });
      assert.equal(synced2.ok, true);

      // Now release the old open()
      releaseOldOpen.resolve();
      const staleRes = await staleCall;
      // Old call must NOT return Org A's secret after sync removed Org A
      assert.equal(staleRes.ok, false, 'stale call must not return removed org item');
      if (!staleRes.ok) {
        assert.equal(staleRes.reason, 'not_found', 'after retry on fresh snapshot, removed item is not_found');
        assert.notEqual(staleRes.reason, 'locked', 'stale sync race must never report locked');
      }

      // Org B MUST still be open and readable without re-opening Org A
      const bRes = await ctrl2.handleItemMessage({ type: 'getItemDetail', itemId: 's-b' });
      assert.equal(bRes.ok, true, 'newer org B must remain open after old open() finishes');
      if (bRes.ok && 'detail' in bRes) assert.equal(bRes.detail.name, 'Org B Secret');

      // The stale SharedLogins instance must have been closed
      assert.ok(firstOpened);
      await assert.rejects(
        () => firstOpened!.detail(cipherA),
        (err: unknown) => err instanceof SharedLoginError && err.problem === 'closed',
      );
      // Verify Org A was never reopened after Org B synced
      const orgBIdx = openedOrgs.findIndex((ids) => ids.includes('org-b'));
      assert.ok(orgBIdx >= 0);
      assert.equal(
        openedOrgs.slice(orgBIdx + 1).some((ids) => ids.includes('org-a')),
        false,
        'Org A must never be reopened after Org B synced',
      );
    } finally {
      SharedLogins.open = origOpen;
    }
  });

  it('sync switching reprompt on, viewPassword off, or removing member mid-flight is caught without reporting locked', async () => {
    const acct = await makeV1AccountData();
    const rsa = await rsaPair();
    const orgKey = randomBytes(64);
    const wrappedPrivateKey = await encryptV1(rsa.pkcs8, acct.userKey.rawKey);
    const baseCipher = await makeSharedLoginCipher({
      id: 's-flip',
      orgId: 'org-1',
      orgKey,
      name: 'Flip Login',
      username: 'flip@team.test',
      password: SHARED_PW,
      totp: SHARED_TOTP,
      viewPassword: true,
      reprompt: 0,
    });

    const orgEntry = { id: 'org-1', name: 'Org One', status: 2, enabled: true, key: await wrapOrgKey(rsa.publicKey, orgKey) };
    let syncState: { profile: Record<string, unknown>; ciphers: unknown[] } = {
      profile: { privateKey: wrappedPrivateKey, organizations: [orgEntry] },
      ciphers: [baseCipher],
    };

    const { ext } = makeMockExt();
    const ctrl = createBackgroundController(ext, makeFakeFetch({ wrappedUserKey: acct.wrappedUserKey, getSync: () => syncState }));
    await ctrl.handleMessage({ type: 'connect', serverUrl: SERVER, email: EMAIL, masterPassword: PASSWORD, stayDuration: '4h' } as BgRequest);
    await ctrl.handleMessage({ type: 'sync' });

    // Helper: pause inside SharedLogins.prototype.value while we run a sync
    const origValue = SharedLogins.prototype.value;
    async function runWithMidFlightSync(nextState: typeof syncState) {
      const entered = deferred();
      const release = deferred();
      SharedLogins.prototype.value = async function (cipher, target) {
        const out = await origValue.call(this, cipher, target);
        entered.resolve();
        await release.promise;
        return out;
      };
      try {
        const p = ctrl.handleItemMessage({ type: 'revealItemSecret', itemId: 's-flip', target: { kind: 'password' } });
        await entered.promise;
        syncState = nextState;
        await ctrl.handleMessage({ type: 'sync' });
        release.resolve();
        return await p;
      } finally {
        SharedLogins.prototype.value = origValue;
      }
    }

    // 1. viewPassword flipped to false mid-flight -> retry catches it -> view_password_denied
    const vpRes = await runWithMidFlightSync({
      profile: { privateKey: wrappedPrivateKey, organizations: [orgEntry] },
      ciphers: [{ ...baseCipher, viewPassword: false }],
    });
    assert.equal(vpRes.ok, false);
    if (!vpRes.ok) assert.equal(vpRes.reason, 'view_password_denied');

    // Reset back to baseCipher before next sub-case
    syncState = { profile: { privateKey: wrappedPrivateKey, organizations: [orgEntry] }, ciphers: [baseCipher] };
    await ctrl.handleMessage({ type: 'sync' });

    // 2. reprompt flipped to 1 mid-flight -> retry catches it -> reprompt_required
    const repRes = await runWithMidFlightSync({
      profile: { privateKey: wrappedPrivateKey, organizations: [orgEntry] },
      ciphers: [{ ...baseCipher, reprompt: 1 }],
    });
    assert.equal(repRes.ok, false);
    if (!repRes.ok) assert.equal(repRes.reason, 'reprompt_required');

    // Reset back to baseCipher before next sub-case
    syncState = { profile: { privateKey: wrappedPrivateKey, organizations: [orgEntry] }, ciphers: [baseCipher] };
    await ctrl.handleMessage({ type: 'sync' });

    // 3. member removed mid-flight -> retry catches it -> not_found (never locked, never password)
    const rmRes = await runWithMidFlightSync({
      profile: { privateKey: wrappedPrivateKey, organizations: [] },
      ciphers: [],
    });
    assert.equal(rmRes.ok, false);
    if (!rmRes.ok) {
      assert.equal(rmRes.reason, 'not_found');
      assert.notEqual(rmRes.reason, 'locked');
    }
  });

  it('a failed save keeps the open keys', async () => {
    const acct = await makeV1AccountData();
    const rsa = await rsaPair();
    const orgKeyA = randomBytes(64);
    const wrappedPrivateKey = await encryptV1(rsa.pkcs8, acct.userKey.rawKey);
    const cipherA = await makeSharedLoginCipher({
      id: 's-old-a',
      orgId: 'org-a',
      orgKey: orgKeyA,
      name: 'Org A Old',
      username: 'a',
      password: 'pwA',
      viewPassword: true,
    });
    let syncState = {
      profile: {
        privateKey: wrappedPrivateKey,
        organizations: [{ id: 'org-a', name: 'Org A', status: 2, enabled: true, key: await wrapOrgKey(rsa.publicKey, orgKeyA) }],
      },
      ciphers: [cipherA],
    };

    const origOpen = SharedLogins.open.bind(SharedLogins);
    let openCalls = 0;
    SharedLogins.open = async (profile, userKey, signal) => {
      openCalls++;
      return origOpen(profile, userKey, signal);
    };
    try {
      const { ext } = makeMockExt();
      const ctrl = createBackgroundController(ext, makeFakeFetch({ wrappedUserKey: acct.wrappedUserKey, getSync: () => syncState }));
      await ctrl.handleMessage({ type: 'connect', serverUrl: SERVER, email: EMAIL, masterPassword: PASSWORD, stayDuration: '4h' } as BgRequest);
      await ctrl.handleMessage({ type: 'sync' });
      const openCallsBeforeFail = openCalls;
      assert.ok(openCallsBeforeFail >= 1, 'organisation must be opened before the failed sync');

      const origSet = ext.storage.local.set.bind(ext.storage.local);
      ext.storage.local.set = async (items) => {
        if (LOCAL_SYNC_CACHE in items) throw new Error('disk full');
        return origSet(items);
      };
      syncState = {
        profile: { privateKey: wrappedPrivateKey, organizations: [] },
        ciphers: [],
      };
      const failedSync = await ctrl.handleMessage({ type: 'sync' });
      assert.equal(failedSync.ok, true);
      ext.storage.local.set = origSet;

      const stillOpenA = await ctrl.handleItemMessage({ type: 'getItemDetail', itemId: 's-old-a' });
      assert.equal(stillOpenA.ok, true, 'failed save must leave Org A open and usable');
      assert.equal(openCalls, openCallsBeforeFail, 'failed save must not re-open organisation keys from disk');
    } finally {
      SharedLogins.open = origOpen;
    }
  });

  it('a cold search that read the old vault during a save never opens the old organisation', async () => {
    const acct = await makeV1AccountData();
    const rsa = await rsaPair();
    const orgKeyA = randomBytes(64);
    const orgKeyB = randomBytes(64);
    const wrappedPrivateKey = await encryptV1(rsa.pkcs8, acct.userKey.rawKey);
    const cipherA = await makeSharedLoginCipher({
      id: 's-old-a',
      orgId: 'org-a',
      orgKey: orgKeyA,
      name: 'Org A Old',
      username: 'a',
      password: 'pwA',
      viewPassword: true,
    });
    const cipherB = await makeSharedLoginCipher({
      id: 's-new-b',
      orgId: 'org-b',
      orgKey: orgKeyB,
      name: 'Org B New',
      username: 'b',
      password: 'pwB',
      viewPassword: true,
    });

    let syncState = {
      profile: {
        privateKey: wrappedPrivateKey,
        organizations: [{ id: 'org-a', name: 'Org A', status: 2, enabled: true, key: await wrapOrgKey(rsa.publicKey, orgKeyA) }],
      },
      ciphers: [cipherA],
    };

    const { ext } = makeMockExt();
    const ctrl = createBackgroundController(ext, makeFakeFetch({ wrappedUserKey: acct.wrappedUserKey, getSync: () => syncState }));
    await ctrl.handleMessage({ type: 'connect', serverUrl: SERVER, email: EMAIL, masterPassword: PASSWORD, stayDuration: '4h' } as BgRequest);
    await ctrl.handleMessage({ type: 'sync' });

    const releaseAssets = deferred();
    const fakeLoader = async () => {
      await releaseAssets.promise;
      return { wasmBytes: new Uint8Array(), pslBytes: new Uint8Array() };
    };
    const ctrl2 = createBackgroundController(
      ext,
      makeFakeFetch({ wrappedUserKey: acct.wrappedUserKey, getSync: () => syncState }),
      { coreAssetLoader: fakeLoader },
    );

    const origSet = ext.storage.local.set.bind(ext.storage.local);
    const origGet = ext.storage.local.get.bind(ext.storage.local);
    const origOpen = SharedLogins.open.bind(SharedLogins);
    const saveEntered = deferred();
    const releaseSave = deferred();
    const getEntered = deferred();
    const releaseGet = deferred();
    let armSavePause = true;
    let armGetPause = true;
    const openedOrgs: string[][] = [];

    SharedLogins.open = async (profile, userKey, signal) => {
      const p = profile as { organizations?: Array<{ id: string }> } | null;
      openedOrgs.push((p?.organizations ?? []).map((o) => o.id));
      return origOpen(profile, userKey, signal);
    };
    ext.storage.local.set = async (items) => {
      if (armSavePause && LOCAL_SYNC_CACHE in items) {
        armSavePause = false;
        saveEntered.resolve();
        await releaseSave.promise;
      }
      return origSet(items);
    };
    ext.storage.local.get = async (keys) => {
      if (armGetPause && keys === LOCAL_SYNC_CACHE) {
        armGetPause = false;
        getEntered.resolve();
        await releaseGet.promise;
      }
      return origGet(keys);
    };

    try {
      const queryP = ctrl2.handleCoreQuery({ type: 'queryCore', query: 'Org', pageUrl: null });
      await getEntered.promise;

      syncState = {
        profile: {
          privateKey: wrappedPrivateKey,
          organizations: [{ id: 'org-b', name: 'Org B', status: 2, enabled: true, key: await wrapOrgKey(rsa.publicKey, orgKeyB) }],
        },
        ciphers: [cipherB],
      };
      const syncBP = ctrl2.handleMessage({ type: 'sync' });
      await saveEntered.promise;

      releaseGet.resolve();
      releaseSave.resolve();
      await syncBP;
      releaseAssets.resolve();
      await queryP;

      assert.equal(
        openedOrgs.some((ids) => ids.includes('org-a')),
        false,
        'cold search that read old Org A cache during save must not open Org A after sync B',
      );
      const bDetail = await ctrl2.handleItemMessage({ type: 'getItemDetail', itemId: 's-new-b' });
      assert.equal(bDetail.ok, true, 'Org B must stay open');
    } finally {
      SharedLogins.open = origOpen;
      ext.storage.local.set = origSet;
      ext.storage.local.get = origGet;
    }
  });

  it('copyItemValue totp retries on stale sync instead of returning unreadable/damaged error', async () => {
    const acct = await makeV1AccountData();
    const rsa = await rsaPair();
    const orgKey = randomBytes(64);
    const wrappedPrivateKey = await encryptV1(rsa.pkcs8, acct.userKey.rawKey);
    const cipher = await makeSharedLoginCipher({
      id: 's-totp-stale',
      orgId: 'org-1',
      orgKey,
      name: 'Totp Login',
      username: 't',
      password: SHARED_PW,
      totp: SHARED_TOTP,
      viewPassword: true,
    });
    const orgEntry = { id: 'org-1', name: 'Org One', status: 2, enabled: true, key: await wrapOrgKey(rsa.publicKey, orgKey) };
    let syncState: { profile: Record<string, unknown>; ciphers: unknown[] } = {
      profile: { privateKey: wrappedPrivateKey, organizations: [orgEntry] },
      ciphers: [cipher],
    };

    const { ext } = makeMockExt();
    const ctrl = createBackgroundController(ext, makeFakeFetch({ wrappedUserKey: acct.wrappedUserKey, getSync: () => syncState }));
    await ctrl.handleMessage({ type: 'connect', serverUrl: SERVER, email: EMAIL, masterPassword: PASSWORD, stayDuration: '4h' } as BgRequest);
    await ctrl.handleMessage({ type: 'sync' });

    const origTotpKey = SharedLogins.prototype.totpKey;
    const entered = deferred();
    const release = deferred();
    let paused = false;
    SharedLogins.prototype.totpKey = async function (c) {
      if (!paused) {
        paused = true;
        entered.resolve();
        await release.promise;
        throw new SharedLoginError('closed');
      }
      return origTotpKey.call(this, c);
    };
    try {
      const p = ctrl.handleItemMessage({ type: 'copyItemValue', itemId: 's-totp-stale', target: { kind: 'totp' } });
      await entered.promise;
      syncState = { profile: { privateKey: wrappedPrivateKey, organizations: [] }, ciphers: [] };
      await ctrl.handleMessage({ type: 'sync' });
      release.resolve();
      const res = await p;
      assert.equal(res.ok, false);
      if (!res.ok) {
        assert.equal(res.reason, 'not_found', 'stale TOTP copy catch must retry and report not_found, not unreadable/locked');
      }
    } finally {
      SharedLogins.prototype.totpKey = origTotpKey;
    }
  });

  it('fetchSync rejects incomplete /api/sync replies without wiping saved logins or Recent, and accepts ciphers: []', async () => {
    const acct = await makeV1AccountData();
    const rsa = await rsaPair();
    const orgKey = randomBytes(64);
    const wrappedPrivateKey = await encryptV1(rsa.pkcs8, acct.userKey.rawKey);
    const cipher = await makeSharedLoginCipher({
      id: 's-keep',
      orgId: 'org-1',
      orgKey,
      name: 'Keep Login',
      username: 'keep@team.test',
      password: SHARED_PW,
      viewPassword: true,
    });
    const goodBody = JSON.stringify({
      profile: {
        privateKey: wrappedPrivateKey,
        organizations: [{ id: 'org-1', name: 'Org One', status: 2, enabled: true, key: await wrapOrgKey(rsa.publicKey, orgKey) }],
      },
      ciphers: [cipher],
    });
    let syncBody = goodBody;
    const fakeFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith('/api/accounts/prelogin') || url.endsWith('/identity/accounts/prelogin')) {
        return new Response(JSON.stringify({ kdf: KDF.kdf, kdfIterations: KDF.iterations }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      if (url.endsWith('/identity/connect/token')) {
        return new Response(
          JSON.stringify({ access_token: 'tok-1', refresh_token: 'ref-1', Key: acct.wrappedUserKey }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url.endsWith('/api/sync')) {
        return new Response(syncBody, { status: 200, headers: { 'content-type': 'application/json' } });
      }
      return new Response('not found', { status: 404 });
    };

    const { ext, local } = makeMockExt();
    const ctrl = createBackgroundController(ext, fakeFetch);
    await ctrl.handleMessage({ type: 'connect', serverUrl: SERVER, email: EMAIL, masterPassword: PASSWORD, stayDuration: '4h' } as BgRequest);
    const first = await ctrl.handleMessage({ type: 'sync' });
    assert.equal(first.ok, true);
    await ctrl.handleItemMessage({ type: 'recordRecent', itemId: 's-keep' });

    const badReplies = ['{}', 'null', '[]', '{"ciphers":null}', '{"ciphers":{}}'];
    const storedAcct = local.get(LOCAL_ACCOUNT) as StoredAccount;
    const binding = { serverUrl: storedAcct.serverUrl, email: storedAcct.email, deviceId: storedAcct.deviceId };

    for (const bad of badReplies) {
      syncBody = bad;
      const res: BgResponse = await ctrl.handleMessage({ type: 'sync' });
      assert.equal(res.ok, true, `sync should not crash on ${bad}`);
      if (!res.ok) return;
      assert.equal(res.state.items.some((i) => i.id === 's-keep'), true, `saved login must remain on ${bad}`);
      assert.equal(res.state.serverNote?.kind, 'problem', `should show problem note on ${bad}`);
      if (res.state.serverNote?.kind === 'problem') {
        assert.match(res.state.serverNote.message, /incomplete answer/i, `message on ${bad}`);
      }
      const recent = await decryptRecentList(local.get(LOCAL_RECENT), acct.userKey, binding);
      assert.equal(recent.some((e) => e.id === 's-keep'), true, `Recent must remain on ${bad}`);
    }

    // Empty array stays valid (a really empty vault)
    syncBody = JSON.stringify({ profile: { privateKey: wrappedPrivateKey, organizations: [] }, ciphers: [] });
    const emptyRes: BgResponse = await ctrl.handleMessage({ type: 'sync' });
    assert.equal(emptyRes.ok, true);
    if (!emptyRes.ok) return;
    assert.equal(emptyRes.state.items.length, 0);
    assert.equal(emptyRes.state.serverNote, null);
  });

  it('always emits a closed organisation entry when sharedState is closed (open failure or orphan organizationId)', async () => {
    const acct = await makeV1AccountData();
    const rsa = await rsaPair();
    const orgKey = randomBytes(64);
    const wrappedPrivateKey = await encryptV1(rsa.pkcs8, acct.userKey.rawKey);
    const wrappedOrgKey = await wrapOrgKey(rsa.publicKey, orgKey);

    const openCipher = await makeSharedLoginCipher({
      id: 's-open-p1',
      orgId: 'org-open',
      orgKey,
      name: 'Open Shared',
      username: 'open@team.test',
      password: SHARED_PW,
      viewPassword: true,
    });
    const orphanCipher = await makeSharedLoginCipher({
      id: 's-orphan-p1',
      orgId: 'org-missing',
      orgKey,
      name: 'Orphan Shared',
      username: 'orphan@team.test',
      password: SHARED_PW,
      viewPassword: true,
    });

    let syncState: { profile: Record<string, unknown>; ciphers: unknown[] } = {
      profile: {
        privateKey: wrappedPrivateKey,
        organizations: [
          { id: 'org-open', name: 'Open Org', status: 2, enabled: true, key: wrappedOrgKey },
        ],
      },
      ciphers: [openCipher, orphanCipher],
    };

    const { ext } = makeMockExt();
    const ctrl = createBackgroundController(
      ext,
      makeFakeFetch({ wrappedUserKey: acct.wrappedUserKey, getSync: () => syncState }),
    );
    await ctrl.handleMessage({
      type: 'connect',
      serverUrl: SERVER,
      email: EMAIL,
      masterPassword: PASSWORD,
      stayDuration: '4h',
    } as BgRequest);
    const orphanRes: BgResponse = await ctrl.handleMessage({ type: 'sync' });
    assert.equal(orphanRes.ok, true);
    if (!orphanRes.ok) return;
    assert.equal(
      orphanRes.state.items.some((i) => i.id === 's-orphan-p1' && i.sharedState === 'closed'),
      true,
      'orphan shared cipher should be marked sharedState: closed',
    );
    assert.equal(
      (orphanRes.state.organizations ?? []).some((o) => o.state === 'closed'),
      true,
      'orphan shared cipher must add a closed entry in state.organizations',
    );

    // Force getOrOpenShared to return null by making SharedLogins.open reject.
    syncState = {
      profile: {
        privateKey: wrappedPrivateKey,
        organizations: [
          { id: 'org-open', name: 'Open Org', status: 2, enabled: true, key: wrappedOrgKey },
        ],
      },
      ciphers: [openCipher],
    };
    const origOpen = SharedLogins.open;
    (SharedLogins as unknown as { open: typeof SharedLogins.open }).open = async () => {
      throw new Error('simulated open failure');
    };
    try {
      const failRes: BgResponse = await ctrl.handleMessage({ type: 'sync' });
      assert.equal(failRes.ok, true);
      if (!failRes.ok) return;
      assert.equal(
        failRes.state.items.some((i) => i.id === 's-open-p1' && i.sharedState === 'closed'),
        true,
        'shared cipher should be marked sharedState: closed when SharedLogins.open fails',
      );
      assert.equal(
        (failRes.state.organizations ?? []).some((o) => o.state === 'closed' && o.name === 'Open Org'),
        true,
        'profile org must be emitted as closed when SharedLogins.open fails',
      );
    } finally {
      (SharedLogins as unknown as { open: typeof SharedLogins.open }).open = origOpen;
    }

    // Also prove fallback closed entry when no profile orgs exist and SharedLogins.open fails.
    syncState = {
      profile: { privateKey: wrappedPrivateKey, organizations: [] },
      ciphers: [orphanCipher],
    };
    (SharedLogins as unknown as { open: typeof SharedLogins.open }).open = async () => {
      throw new Error('simulated open failure 2');
    };
    try {
      const fallbackRes: BgResponse = await ctrl.handleMessage({ type: 'sync' });
      assert.equal(fallbackRes.ok, true);
      if (!fallbackRes.ok) return;
      assert.equal(
        fallbackRes.state.items.some((i) => i.id === 's-orphan-p1' && i.sharedState === 'closed'),
        true,
      );
      assert.equal(
        (fallbackRes.state.organizations ?? []).some((o) => o.state === 'closed'),
        true,
        'fallback closed org entry must be emitted when profile.organizations is empty',
      );
    } finally {
      (SharedLogins as unknown as { open: typeof SharedLogins.open }).open = origOpen;
    }
  });

  it('marks organisations closed when shared.listForCore throws', async () => {
    const acct = await makeV1AccountData();
    const rsa = await rsaPair();
    const orgKey = randomBytes(64);
    const wrappedPrivateKey = await encryptV1(rsa.pkcs8, acct.userKey.rawKey);
    const wrappedOrgKey = await wrapOrgKey(rsa.publicKey, orgKey);

    const openCipher = await makeSharedLoginCipher({
      id: 's-list-throw',
      orgId: 'org-open',
      orgKey,
      name: 'Open Shared',
      username: 'open@team.test',
      password: SHARED_PW,
      viewPassword: true,
    });

    const syncState = {
      profile: {
        privateKey: wrappedPrivateKey,
        organizations: [
          { id: 'org-open', name: 'Open Org', status: 2, enabled: true, key: wrappedOrgKey },
        ],
      },
      ciphers: [openCipher],
    };

    const { ext } = makeMockExt();
    const ctrl = createBackgroundController(
      ext,
      makeFakeFetch({ wrappedUserKey: acct.wrappedUserKey, getSync: () => syncState }),
    );
    await ctrl.handleMessage({
      type: 'connect',
      serverUrl: SERVER,
      email: EMAIL,
      masterPassword: PASSWORD,
      stayDuration: '4h',
    } as BgRequest);

    const origListForCore = SharedLogins.prototype.listForCore;
    SharedLogins.prototype.listForCore = async () => {
      throw new Error('simulated listForCore failure');
    };
    try {
      const res: BgResponse = await ctrl.handleMessage({ type: 'sync' });
      assert.equal(res.ok, true);
      if (!res.ok) return;
      assert.equal(
        (res.state.organizations ?? []).some((o) => o.id === 'org-open' && o.state === 'closed'),
        true,
        'organisation must be marked closed when listForCore throws',
      );
      const placeholder = res.state.items.find((i) => i.id === 's-list-throw');
      assert.ok(placeholder, 'closed placeholder item must be emitted when listForCore throws');
      assert.equal(placeholder.shared, true);
      assert.equal(placeholder.sharedState, 'closed');
      assert.equal(placeholder.organisation, 'Open Org');
      assert.match(placeholder.error ?? '', /Open Org/);
    } finally {
      SharedLogins.prototype.listForCore = origListForCore;
    }
  });
});
