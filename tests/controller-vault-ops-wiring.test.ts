import assert from 'node:assert/strict';
import fs from 'node:fs';
import { describe, it } from 'node:test';
import { createBackgroundController } from '../src/background/controller.js';
import { bytesToBase64, randomBytes, toArrayBuffer, utf8ToBytes } from '../src/crypto/bytes.js';
import { decryptCustomField, FIELD_TYPE_HIDDEN, FIELD_TYPE_TEXT } from '../src/crypto/custom-fields.js';
import { decryptV1String, encryptV1 } from '../src/crypto/enc-v1.js';
import { deriveMasterKey, stretchMasterKey } from '../src/crypto/kdf.js';
import { decryptFolderName } from '../src/crypto/folders.js';
import { LOCAL_ACCOUNT, LOCAL_SYNC_CACHE } from '../src/platform/storage-keys.js';
import type { WebExtApi } from '../src/platform/ext.js';
import type { BgVaultOpsRequest } from '../src/types/messages.js';
import type { StoredAccount } from '../src/types/vault.js';

const BASE = 'https://vault.example.test';
const TOKEN = 'live-access-token-abc';

const jsonRes = (data: unknown, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json' },
  });

function createMockExt() {
  const local = new Map<string, unknown>();
  const session = new Map<string, unknown>();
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
    runtime: {
      id: 'mock-ext-id',
      getURL: (p) => `chrome-extension://mock-ext-id/${p}`,
      async sendMessage<T = unknown>() { return undefined as T; },
      onMessage: { addListener() {} },
    },
  };
  return { ext, local, session };
}

async function createWrappedOrgFixture(userKey: Uint8Array) {
  const keyPair = await crypto.subtle.generateKey(
    {
      name: 'RSA-OAEP',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-1',
    },
    true,
    ['encrypt', 'decrypt'],
  );
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', keyPair.privateKey));
  const wrappedPrivateKey = await encryptV1(pkcs8, userKey);
  const orgKey = randomBytes(64);
  const wrappedOrgKeyBytes = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, keyPair.publicKey, toArrayBuffer(orgKey)),
  );
  const wrappedOrgKey = `4.${bytesToBase64(wrappedOrgKeyBytes)}`;
  return { orgKey, wrappedPrivateKey, wrappedOrgKey };
}

async function seedUnlockedVault(
  mock: ReturnType<typeof createMockExt>,
  now: number,
  opts?: {
    accessToken?: string | null;
    profile?: Record<string, unknown>;
    collections?: Array<Record<string, unknown>>;
    ciphers?: Array<Record<string, unknown>>;
  },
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
  const syncCache: Record<string, unknown> = {
    syncedAt: now,
    ciphers: opts?.ciphers ?? [],
    ...(opts?.profile ? { profile: opts.profile } : {}),
    ...(opts?.collections ? { collections: opts.collections } : {}),
  };
  await mock.ext.storage.local.set({
    [LOCAL_ACCOUNT]: account,
    [LOCAL_SYNC_CACHE]: syncCache,
  });
  await mock.ext.storage.session.set({
    userKeyB64: bytesToBase64(userKey),
    userKeyVersion: 1,
    accessToken: opts?.accessToken === undefined ? TOKEN : opts.accessToken,
    lockAt: now + 60_000,
    stayDuration: '12h',
  });
  return { userKey };
}

describe('Wave 3 vault-ops background controller wiring', () => {
  it('registers all 11 vault-ops message types behind isAllowedSender in background/index.ts', () => {
    const src = fs.readFileSync('src/background/index.ts', 'utf8');
    const types = [
      'vaultTrashCipher',
      'vaultRestoreCipher',
      'vaultPermanentDeleteCipher',
      'vaultCreateFolder',
      'vaultRenameFolder',
      'vaultDeleteFolder',
      'vaultSetCipherMeta',
      'vaultSaveCustomFields',
      'vaultMatchItemUris',
      'vaultCreateOrgLogin',
      'vaultEditOrgLogin',
    ];
    for (const t of types) {
      assert.ok(src.includes(`'${t}'`), `Missing ${t} in background/index.ts`);
    }
    const guardIdx = src.indexOf('isAllowedSender(sender,');
    const dispatchIdx = src.indexOf('VAULT_OPS_REQUEST_TYPES.has(req.type)');
    assert.ok(guardIdx > 0 && dispatchIdx > guardIdx, 'VAULT_OPS_REQUEST_TYPES must sit behind isAllowedSender');
  });

  it('fails closed with locked on all 11 routes when vault is locked', async () => {
    let fetchCount = 0;
    const mock = createMockExt();
    const ctrl = createBackgroundController(mock.ext, (async () => {
      fetchCount++;
      return jsonRes({});
    }) as typeof fetch);

    const routes: BgVaultOpsRequest[] = [
      { type: 'vaultTrashCipher', itemId: 'c1' },
      { type: 'vaultRestoreCipher', itemId: 'c1' },
      { type: 'vaultPermanentDeleteCipher', itemId: 'c1', confirmed: true },
      { type: 'vaultCreateFolder', name: 'Work' },
      { type: 'vaultRenameFolder', folderId: 'f1', name: 'Home' },
      { type: 'vaultDeleteFolder', folderId: 'f1', confirmed: true },
      { type: 'vaultSetCipherMeta', itemId: 'c1', patch: { favorite: true } },
      { type: 'vaultSaveCustomFields', itemId: 'c1', fields: [] },
      { type: 'vaultMatchItemUris', uris: [{ uri: 'https://example.test/', match: 0 }], pageUrl: 'https://example.test/' },
      { type: 'vaultCreateOrgLogin', draft: { organizationId: 'org-1', collectionIds: ['col-w'], name: 'Shared' } },
      { type: 'vaultEditOrgLogin', itemId: 'c1', changes: { name: 'Updated' } },
    ];
    for (const req of routes) {
      const res = await ctrl.handleVaultOpsMessage(req);
      assert.equal(res.ok, false, `Expected locked failure for ${req.type}`);
      if (!res.ok) assert.equal(res.code, 'locked');
    }
    assert.equal(fetchCount, 0);
  });

  it('enforces confirmed: true on destructive deletes and executes trash/folder/meta/fields/URI happy paths', async () => {
    const now = Date.now();
    const mock = createMockExt();
    const { userKey } = await seedUnlockedVault(mock, now);
    const hiddenSecret = 'HiddenWiringSecret-77!';
    const rawCipher: Record<string, unknown> = {
      id: 'c-1',
      type: 1,
      favorite: false,
      folderId: null,
      unknownKeep: { flag: true },
      attachments: [{ id: 'att-1' }],
      login: { fido2Credentials: [{ credentialId: 'pk-1' }] },
      fields: [],
    };
    const seen: Array<{ method: string; url: string; body: string | null }> = [];
    const ctrl = createBackgroundController(
      mock.ext,
      (async (input, init) => {
        const url = String(input);
        const method = init?.method ?? 'GET';
        const body = typeof init?.body === 'string' ? init.body : null;
        seen.push({ method, url, body });
        if (url.endsWith('/api/sync')) {
          return jsonRes({ ciphers: [], profile: {} });
        }
        if (url.endsWith('/api/folders') && method === 'POST') {
          const parsed = JSON.parse(body!) as { name: string };
          return jsonRes({ id: 'fld-1', name: parsed.name });
        }
        if (url.endsWith('/api/folders/fld-1') && method === 'PUT') {
          const parsed = JSON.parse(body!) as { name: string };
          return jsonRes({ id: 'fld-1', name: parsed.name });
        }
        if (url.endsWith('/api/ciphers/c-1') && method === 'GET') {
          return jsonRes(rawCipher);
        }
        if (url.endsWith('/api/ciphers/c-1') && method === 'PUT') {
          return jsonRes({ id: 'c-1' });
        }
        if (url.endsWith('/restore')) {
          return jsonRes({ id: 'c-1', deletedDate: null });
        }
        return new Response(null, { status: 204 });
      }) as typeof fetch,
      { now: () => now },
    );

    // Unconfirmed destructive ops rejected before network.
    const unconfDel = await ctrl.handleVaultOpsMessage({
      type: 'vaultPermanentDeleteCipher',
      itemId: 'c-1',
      confirmed: false,
    });
    assert.deepEqual(unconfDel, {
      ok: false,
      code: 'confirmation_required',
      error: 'Explicit confirmation is required for this action.',
    });
    const unconfFld = await ctrl.handleVaultOpsMessage({
      type: 'vaultDeleteFolder',
      folderId: 'fld-1',
      confirmed: false,
    });
    assert.equal(unconfFld.ok, false);
    if (!unconfFld.ok) assert.equal(unconfFld.code, 'confirmation_required');
    assert.equal(seen.length, 0);

    // Trash / restore / permanent delete (confirmed).
    assert.equal((await ctrl.handleVaultOpsMessage({ type: 'vaultTrashCipher', itemId: 'c-1' })).ok, true);
    assert.equal((await ctrl.handleVaultOpsMessage({ type: 'vaultRestoreCipher', itemId: 'c-1' })).ok, true);
    assert.equal(
      (await ctrl.handleVaultOpsMessage({ type: 'vaultPermanentDeleteCipher', itemId: 'c-1', confirmed: true })).ok,
      true,
    );

    // Folder create / rename / delete (confirmed) with V1 decryption check.
    const createdFld = await ctrl.handleVaultOpsMessage({ type: 'vaultCreateFolder', name: '  Work  ' });
    assert.equal(createdFld.ok, true);
    const fldPost = seen.find((s) => s.method === 'POST' && s.url.endsWith('/api/folders'));
    assert.ok(fldPost?.body);
    assert.equal(await decryptFolderName((JSON.parse(fldPost!.body!) as { name: string }).name, { version: 1, rawKey: userKey }), 'Work');

    assert.equal(
      (await ctrl.handleVaultOpsMessage({ type: 'vaultRenameFolder', folderId: 'fld-1', name: 'Ops' })).ok,
      true,
    );
    assert.equal(
      (await ctrl.handleVaultOpsMessage({ type: 'vaultDeleteFolder', folderId: 'fld-1', confirmed: true })).ok,
      true,
    );

    // Cipher meta patch preserves unknown fields.
    assert.equal(
      (await ctrl.handleVaultOpsMessage({ type: 'vaultSetCipherMeta', itemId: 'c-1', patch: { favorite: true, folderId: 'fld-1' } })).ok,
      true,
    );
    const metaPut = seen.find((s) => s.method === 'PUT' && s.url.endsWith('/api/ciphers/c-1'));
    const metaJson = JSON.parse(metaPut!.body!) as Record<string, unknown>;
    assert.equal(metaJson.favorite, true);
    assert.equal(metaJson.folderId, 'fld-1');
    assert.deepEqual(metaJson.unknownKeep, { flag: true });

    // Custom fields encrypted with userKey and zero hidden-value echo.
    const cfRes = await ctrl.handleVaultOpsMessage({
      type: 'vaultSaveCustomFields',
      itemId: 'c-1',
      fields: [
        { name: 'Role', value: 'Admin', type: FIELD_TYPE_TEXT },
        { name: 'Recovery', value: hiddenSecret, type: FIELD_TYPE_HIDDEN },
      ],
    });
    assert.deepEqual(cfRes, { ok: true, id: 'c-1', fieldCount: 2 });
    assert.equal(JSON.stringify(cfRes).includes(hiddenSecret), false);
    const cfPut = [...seen].reverse().find((s) => s.method === 'PUT' && s.url.endsWith('/api/ciphers/c-1'));
    assert.equal(cfPut!.body!.includes(hiddenSecret), false);
    const encFields = (JSON.parse(cfPut!.body!) as { fields: Array<{ name: string; value: string; type: number }> }).fields;
    assert.equal((await decryptCustomField(encFields[1]!, userKey)).value, hiddenSecret);

    // URI matching disables mode 4 regex and matches exact/domain modes.
    const matchRes = await ctrl.handleVaultOpsMessage({
      type: 'vaultMatchItemUris',
      uris: [
        { uri: '.*example\\.test.*', match: 4 },
        { uri: 'https://app.example.test/login', match: 0 },
      ],
      pageUrl: 'https://app.example.test/dashboard',
    });
    assert.equal(matchRes.ok, true);
    if (matchRes.ok && 'results' in matchRes) {
      assert.equal(matchRes.matched, true);
      assert.equal(matchRes.results[0]!.matched, false);
      assert.equal(matchRes.results[0]!.reason, 'regex_disabled');
      assert.equal(matchRes.results[1]!.matched, true);
    }
  });

  it('allows offline vaultMatchItemUris without accessToken while blocking writes', async () => {
    const now = Date.now();
    const mock = createMockExt();
    await seedUnlockedVault(mock, now, { accessToken: null });
    const ctrl = createBackgroundController(mock.ext, (async () => jsonRes({})) as typeof fetch, {
      now: () => now,
    });

    const matchRes = await ctrl.handleVaultOpsMessage({
      type: 'vaultMatchItemUris',
      uris: [{ uri: 'https://app.example.test/', match: 0 }],
      pageUrl: 'https://app.example.test/home',
    });
    assert.equal(matchRes.ok, true);
    const writeRes = await ctrl.handleVaultOpsMessage({ type: 'vaultTrashCipher', itemId: 'c1' });
    assert.equal(writeRes.ok, false);
    if (!writeRes.ok) assert.equal(writeRes.code, 'locked');
  });

  it('wires shared org login create/edit and custom fields with real RSA-2048 orgKey & access gates', async () => {
    const now = Date.now();
    const mock = createMockExt();
    const userKey = randomBytes(64);
    const { orgKey, wrappedPrivateKey, wrappedOrgKey } = await createWrappedOrgFixture(userKey);
    const encOldPw = await encryptV1(utf8ToBytes('OrgOldPw!1'), orgKey);
    const encName = await encryptV1(utf8ToBytes('Shared App'), orgKey);

    let currentCipher: Record<string, unknown> = {
      id: 'org-c1',
      type: 1,
      organizationId: 'org-1',
      collectionIds: ['col-w'],
      viewPassword: true,
      edit: true,
      name: encName,
      login: { password: encOldPw, fido2Credentials: [{ credentialId: 'org-pk' }] },
      fields: [],
    };
    let createdBody: Record<string, unknown> | null = null;
    let createInit: RequestInit | undefined;
    let putBody: Record<string, unknown> | null = null;

    const orgProfile = {
      privateKey: wrappedPrivateKey,
      organizations: [{ id: 'org-1', name: 'Acme', status: 2, enabled: true, key: wrappedOrgKey }],
    };
    const orgCollections = [
      { id: 'col-w', organizationId: 'org-1', readOnly: false, hidePasswords: false },
      { id: 'col-ro', organizationId: 'org-1', readOnly: true, hidePasswords: false },
      { id: 'col-hp', organizationId: 'org-1', readOnly: false, hidePasswords: true },
    ];
    const seedOrgCache = async (withCollections: boolean) => {
      await mock.ext.storage.local.set({
        [LOCAL_SYNC_CACHE]: {
          syncedAt: now,
          ciphers: [],
          profile: orgProfile,
          ...(withCollections ? { collections: orgCollections } : {}),
        },
      });
    };

    await mock.ext.storage.local.set({
      [LOCAL_ACCOUNT]: {
        serverUrl: BASE,
        email: 'owner@example.test',
        kdf: { kdf: 0, iterations: 600_000 },
        wrappedUserKey: 'mock-wrapped',
        deviceId: 'dev-1',
        encryptedRefreshToken: null,
      },
    });
    await seedOrgCache(true);
    await mock.ext.storage.session.set({
      userKeyB64: bytesToBase64(userKey),
      userKeyVersion: 1,
      accessToken: TOKEN,
      lockAt: now + 60_000,
      stayDuration: '12h',
    });

    const ctrl = createBackgroundController(
      mock.ext,
      (async (input, init) => {
        const url = String(input);
        const method = init?.method ?? 'GET';
        if (url.endsWith('/api/sync')) return jsonRes({ ciphers: [], profile: orgProfile });
        if (url.endsWith('/api/ciphers/create') && method === 'POST') {
          createInit = init;
          createdBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
          return jsonRes({ id: 'org-new-1' });
        }
        if (url.endsWith('/api/ciphers/org-c1') && method === 'GET') {
          return jsonRes(currentCipher);
        }
        if (url.endsWith('/api/ciphers/org-c1') && method === 'PUT') {
          putBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
          return jsonRes({ id: 'org-c1' });
        }
        return jsonRes({}, 404);
      }) as typeof fetch,
      { now: () => now },
    );

    // Org create encrypts strictly with orgKey and omits credentials.
    const createRes = await ctrl.handleVaultOpsMessage({
      type: 'vaultCreateOrgLogin',
      draft: {
        organizationId: 'org-1',
        collectionIds: ['col-w'],
        name: 'Team Console',
        password: 'SharedPassword-2027!',
      },
    });
    assert.deepEqual(createRes, { ok: true, id: 'org-new-1' });
    assert.equal(createInit?.credentials, 'omit');
    assert.equal(createInit?.redirect, 'manual');
    const cCipher = createdBody!.cipher as { name: string };
    assert.equal(await decryptV1String(cCipher.name, orgKey), 'Team Console');
    await assert.rejects(() => decryptV1String(cCipher.name, userKey));

    // When sync omits collections, org writes fail closed (never grant accidental write access).
    const noColsRes = await ctrl.handleVaultOpsMessage({
      type: 'vaultCreateOrgLogin',
      draft: { organizationId: 'org-1', collectionIds: ['col-w'], name: 'NoCols' },
    });
    assert.equal(noColsRes.ok, false);
    if (!noColsRes.ok) assert.equal(noColsRes.code, 'org_collection_read_only');

    // Re-seed collections metadata for readOnly / hidePasswords / writable org checks.
    await seedOrgCache(true);

    // Read-only collection refused.
    const roRes = await ctrl.handleVaultOpsMessage({
      type: 'vaultCreateOrgLogin',
      draft: { organizationId: 'org-1', collectionIds: ['col-ro'], name: 'Blocked' },
    });
    assert.equal(roRes.ok, false);
    if (!roRes.ok) assert.equal(roRes.code, 'org_collection_read_only');

    // Org custom fields enforce hidePasswords and encrypt strictly with orgKey.
    currentCipher = { ...currentCipher, collectionIds: ['col-hp'] };
    const hpRes = await ctrl.handleVaultOpsMessage({
      type: 'vaultSaveCustomFields',
      itemId: 'org-c1',
      fields: [{ name: 'Token', value: 'SecretVal!', type: FIELD_TYPE_HIDDEN }],
    });
    assert.equal(hpRes.ok, false);
    if (!hpRes.ok) assert.equal(hpRes.code, 'org_password_hidden');

    currentCipher = { ...currentCipher, collectionIds: ['col-w'], viewPassword: true, edit: true };
    const okCf = await ctrl.handleVaultOpsMessage({
      type: 'vaultSaveCustomFields',
      itemId: 'org-c1',
      fields: [{ name: 'Token', value: 'OrgFieldVal!', type: FIELD_TYPE_HIDDEN }],
    });
    assert.deepEqual(okCf, { ok: true, id: 'org-c1', fieldCount: 1 });
    const encFields = putBody!.fields as Array<{ name: string; value: string; type: number }>;
    assert.equal((await decryptCustomField(encFields[0]!, orgKey)).value, 'OrgFieldVal!');
    await assert.rejects(() => decryptCustomField(encFields[0]!, userKey));

    // Missing org key fails closed.
    const missOrg = await ctrl.handleVaultOpsMessage({
      type: 'vaultCreateOrgLogin',
      draft: { organizationId: 'org-unknown', collectionIds: ['col-w'], name: 'NoKey' },
    });
    assert.equal(missOrg.ok, false);
    if (!missOrg.ok) assert.equal(missOrg.code, 'org_key_missing');
  });

  it('aborts queued concurrent calls and refuses to resurrect session when vault locks mid-flight', async () => {
    const now = Date.now();
    const mock = createMockExt();
    await seedUnlockedVault(mock, now);

    let firstStarted!: () => void;
    let releaseFirst!: () => void;
    const startedPromise = new Promise<void>((r) => {
      firstStarted = r;
    });
    const gatePromise = new Promise<void>((r) => {
      releaseFirst = r;
    });
    let fetchCalls = 0;

    const ctrl = createBackgroundController(
      mock.ext,
      (async (input) => {
        fetchCalls++;
        if (String(input).endsWith('/api/folders')) {
          firstStarted();
          await gatePromise;
          return jsonRes({ id: 'fld-late', name: 'enc' });
        }
        return jsonRes({ ciphers: [], profile: {} });
      }) as typeof fetch,
      { now: () => now },
    );

    const call1 = ctrl.handleVaultOpsMessage({ type: 'vaultCreateFolder', name: 'First' });
    const call2 = ctrl.handleVaultOpsMessage({ type: 'vaultTrashCipher', itemId: 'c-2' });

    await startedPromise;
    await ctrl.handleMessage({ type: 'lock' });
    releaseFirst();

    const [res1, res2] = await Promise.all([call1, call2]);
    assert.equal(res1.ok, false);
    if (!res1.ok) assert.equal(res1.code, 'locked');
    assert.equal(res2.ok, false);
    if (!res2.ok) assert.equal(res2.code, 'locked');
    // Second queued write must never reach fetch after lock.
    assert.equal(fetchCalls, 1);
  });

  it('keeps VaultItemSummary.folderId synced across move-to-folder, shared items, delete-folder, and lock', async () => {
    const now = Date.now();
    const mock = createMockExt();
    const { userKey } = await seedUnlockedVault(mock, now);
    const { orgKey, wrappedPrivateKey, wrappedOrgKey } = await createWrappedOrgFixture(userKey);
    const encPersonal = (s: string) => encryptV1(utf8ToBytes(s), userKey);
    const encOrg = (s: string) => encryptV1(utf8ToBytes(s), orgKey);

    let folders = [
      { id: 'fld-1', name: await encPersonal('Work') },
      { id: 'fld-2', name: await encPersonal('Archive') },
    ];
    let ciphers: Array<Record<string, unknown>> = [
      {
        id: 'p-1',
        type: 1,
        folderId: 'fld-1',
        name: await encPersonal('Portal'),
        login: { username: await encPersonal('ada'), uris: [] },
      },
      {
        id: 's-1',
        type: 1,
        organizationId: 'org-1',
        folderId: 'fld-1',
        viewPassword: true,
        name: await encOrg('Team App'),
        login: { username: await encOrg('team'), uris: [] },
      },
    ];
    const profile = {
      privateKey: wrappedPrivateKey,
      organizations: [{ id: 'org-1', name: 'Acme', status: 2, enabled: true, key: wrappedOrgKey }],
    };

    await mock.ext.storage.local.set({
      [LOCAL_SYNC_CACHE]: { syncedAt: now, profile, folders, ciphers },
    });

    const ctrl = createBackgroundController(
      mock.ext,
      (async (input, init) => {
        const url = String(input);
        const method = init?.method ?? 'GET';
        if (method === 'GET' && url.endsWith('/api/ciphers/p-1')) {
          return jsonRes(ciphers.find((c) => c.id === 'p-1'));
        }
        if (method === 'PUT' && url.endsWith('/api/ciphers/p-1')) {
          const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
          ciphers = ciphers.map((c) => (c.id === 'p-1' ? body : c));
          return jsonRes(body);
        }
        if (method === 'DELETE' && url.endsWith('/api/folders/fld-2')) {
          folders = folders.filter((f) => f.id !== 'fld-2');
          ciphers = ciphers.map((c) => (c.folderId === 'fld-2' ? { ...c, folderId: null } : c));
          return jsonRes({});
        }
        if (method === 'GET' && url.includes('/api/sync')) {
          return jsonRes({ profile, folders, ciphers });
        }
        return jsonRes({});
      }) as typeof fetch,
      { now: () => now },
    );

    const readItems = async () => {
      const res = (await ctrl.handleMessage({ type: 'getState' })) as {
        ok: boolean;
        state: { items: Array<{ id: string; folderId?: string | null }> };
      };
      assert.equal(res.ok, true);
      return new Map(res.state.items.map((i) => [i.id, i]));
    };

    let byId = await readItems();
    assert.equal(byId.get('p-1')?.folderId, 'fld-1');
    assert.equal(byId.get('s-1')?.folderId, 'fld-1');

    // Move personal item to fld-2; syncAfterWrite updates cache & summary immediately.
    const moved = await ctrl.handleVaultOpsMessage({
      type: 'vaultSetCipherMeta',
      itemId: 'p-1',
      patch: { folderId: 'fld-2' },
    });
    assert.equal(moved.ok, true);
    byId = await readItems();
    assert.equal(byId.get('p-1')?.folderId, 'fld-2');

    // Delete fld-2; server clears folderId and removes folder; summary reflects change without reload.
    const deleted = await ctrl.handleVaultOpsMessage({
      type: 'vaultDeleteFolder',
      folderId: 'fld-2',
      confirmed: true,
    });
    assert.equal(deleted.ok, true);
    byId = await readItems();
    assert.equal('folderId' in byId.get('p-1')!, false);
    const listRes = await ctrl.handleVaultOpsMessage({ type: 'vaultListFolders' });
    assert.equal(listRes.ok, true);
    if (listRes.ok && 'folders' in listRes) {
      assert.deepEqual(listRes.folders.map((f) => f.id), ['fld-1']);
    }

    // Lock wipes items and refuses folder listing.
    await ctrl.handleMessage({ type: 'lock' });
    const lockedState = (await ctrl.handleMessage({ type: 'getState' })) as {
      state: { items: unknown[] };
    };
    assert.deepEqual(lockedState.state.items, []);
    const lockedFolders = await ctrl.handleVaultOpsMessage({ type: 'vaultListFolders' });
    assert.equal(lockedFolders.ok, false);
  });

  it('vaultListTrash returns decrypted non-secret trashed items only, fails closed when locked, and tracks trash -> restore -> permanent delete', async () => {
    const mock = createMockExt();
    const now = 1_700_000_000_000;
    const { userKey } = await seedUnlockedVault(mock, now);
    const { orgKey, wrappedPrivateKey, wrappedOrgKey } = await createWrappedOrgFixture(userKey);

    const encU = (s: string) => encryptV1(utf8ToBytes(s), userKey);
    const encO = (s: string) => encryptV1(utf8ToBytes(s), orgKey);

    let ciphers: Array<Record<string, unknown>> = [
      {
        id: 'active-1',
        type: 1,
        name: await encU('Active Site'),
        notes: await encU('SUPER_SECRET_NOTE_ACTIVE'),
        deletedDate: null,
        login: {
          username: await encU('active@example.test'),
          password: await encU('SUPER_SECRET_PASS_ACTIVE'),
          totp: await encU('JBSWY3DPEHPK3PXP'),
          uris: [{ uri: await encU('https://active.example.test/login') }],
        },
      },
      {
        id: 'trash-old',
        type: 1,
        name: await encU('Old Deleted Login'),
        notes: await encU('SUPER_SECRET_NOTE_OLD'),
        deletedDate: '2026-12-01T10:00:00.000Z',
        login: {
          username: await encU('old@example.test'),
          password: await encU('SUPER_SECRET_PASS_OLD'),
          totp: await encU('JBSWY3DPEHPK3PXP'),
          uris: [{ uri: await encU('https://old.example.test/signin') }],
        },
      },
      {
        id: 'trash-shared-open',
        type: 1,
        organizationId: 'org-1',
        name: await encO('Shared Trashed Login'),
        notes: await encO('SUPER_SECRET_NOTE_SHARED'),
        deletedDate: '2026-12-15T12:00:00.000Z',
        login: {
          username: await encO('team@acme.test'),
          password: await encO('SUPER_SECRET_PASS_SHARED'),
          uris: [{ uri: await encO('https://team.acme.test/') }],
        },
      },
      {
        id: 'trash-shared-locked',
        type: 1,
        organizationId: 'org-missing',
        name: '2.invalid|ciphertext|blob',
        deletedDate: '2026-12-20T08:00:00.000Z',
        login: { username: '2.bad|u', password: '2.bad|p' },
      },
    ];

    const profile = {
      privateKey: wrappedPrivateKey,
      organizations: [{ id: 'org-1', name: 'Acme', status: 2, enabled: true, key: wrappedOrgKey }],
    };

    await mock.ext.storage.local.set({
      [LOCAL_SYNC_CACHE]: { syncedAt: now, profile, folders: [], ciphers },
    });

    const ctrl = createBackgroundController(
      mock.ext,
      (async (input, init) => {
        const url = String(input);
        const method = init?.method ?? 'GET';
        if (method === 'PUT' && url.endsWith('/api/ciphers/active-1/delete')) {
          ciphers = ciphers.map((c) =>
            c.id === 'active-1' ? { ...c, deletedDate: '2026-12-28T09:00:00.000Z' } : c,
          );
          return jsonRes({});
        }
        if (method === 'PUT' && url.endsWith('/api/ciphers/active-1/restore')) {
          const updated = { ...ciphers.find((c) => c.id === 'active-1')!, deletedDate: null };
          ciphers = ciphers.map((c) => (c.id === 'active-1' ? updated : c));
          return jsonRes(updated);
        }
        if (method === 'DELETE' && url.endsWith('/api/ciphers/trash-old')) {
          ciphers = ciphers.filter((c) => c.id !== 'trash-old');
          return jsonRes({});
        }
        if (method === 'GET' && url.includes('/api/sync')) {
          return jsonRes({ profile, folders: [], ciphers });
        }
        return jsonRes({});
      }) as typeof fetch,
      { now: () => now },
    );

    // Initial list: trashed items only, newest-deleted first, safe placeholder for locked org item.
    const initial = await ctrl.handleVaultOpsMessage({ type: 'vaultListTrash' });
    assert.equal(initial.ok, true);
    if (!initial.ok || !('items' in initial)) return;
    assert.deepEqual(
      initial.items.map((i) => i.id),
      ['trash-shared-locked', 'trash-shared-open', 'trash-old'],
    );
    assert.equal(initial.items[0]!.name, 'Shared item');
    assert.equal(initial.items[0]!.shared, true);
    assert.equal(initial.items[0]!.locked, true);
    assert.equal(initial.items[1]!.name, 'Shared Trashed Login');
    assert.equal(initial.items[1]!.locked, undefined);
    assert.equal(initial.items[1]!.username, 'team@acme.test');
    assert.equal(initial.items[1]!.host, 'team.acme.test');
    assert.equal(initial.items[1]!.organisation, 'Acme');
    assert.equal(initial.items[2]!.name, 'Old Deleted Login');
    assert.equal(initial.items[2]!.username, 'old@example.test');
    assert.equal(initial.items[2]!.host, 'old.example.test');

    // Never expose passwords, notes, TOTP, or raw cipher fields.
    const serialized = JSON.stringify(initial.items);
    for (const secret of [
      'SUPER_SECRET_PASS_OLD',
      'SUPER_SECRET_NOTE_OLD',
      'SUPER_SECRET_PASS_SHARED',
      'SUPER_SECRET_NOTE_SHARED',
      'JBSWY3DPEHPK3PXP',
      'password',
      'notes',
      'totp',
    ]) {
      assert.equal(serialized.includes(secret), false, `Must not leak ${secret}`);
    }

    // Trash active-1 -> appears at top immediately via syncAfterWrite.
    const trashed = await ctrl.handleVaultOpsMessage({ type: 'vaultTrashCipher', itemId: 'active-1' });
    assert.equal(trashed.ok, true);
    const afterTrash = await ctrl.handleVaultOpsMessage({ type: 'vaultListTrash' });
    assert.equal(afterTrash.ok, true);
    if (afterTrash.ok && 'items' in afterTrash) {
      assert.equal(afterTrash.items[0]!.id, 'active-1');
    }

    // Restore active-1 -> removed from trash immediately.
    const restored = await ctrl.handleVaultOpsMessage({ type: 'vaultRestoreCipher', itemId: 'active-1' });
    assert.equal(restored.ok, true);
    const afterRestore = await ctrl.handleVaultOpsMessage({ type: 'vaultListTrash' });
    assert.equal(afterRestore.ok, true);
    if (afterRestore.ok && 'items' in afterRestore) {
      assert.equal(afterRestore.items.some((i) => i.id === 'active-1'), false);
    }

    // Permanent delete without confirmation must fail closed.
    const unconfirmed = await ctrl.handleVaultOpsMessage({
      type: 'vaultPermanentDeleteCipher',
      itemId: 'trash-old',
      confirmed: false,
    });
    assert.equal(unconfirmed.ok, false);
    if (!unconfirmed.ok) assert.equal(unconfirmed.code, 'confirmation_required');

    // Permanent delete with confirmed: true removes item from trash cache immediately.
    const purged = await ctrl.handleVaultOpsMessage({
      type: 'vaultPermanentDeleteCipher',
      itemId: 'trash-old',
      confirmed: true,
    });
    assert.equal(purged.ok, true);
    const afterPurge = await ctrl.handleVaultOpsMessage({ type: 'vaultListTrash' });
    assert.equal(afterPurge.ok, true);
    if (afterPurge.ok && 'items' in afterPurge) {
      assert.equal(afterPurge.items.some((i) => i.id === 'trash-old'), false);
    }

    // Locked vault fails closed.
    await ctrl.handleMessage({ type: 'lock' });
    const lockedTrash = await ctrl.handleVaultOpsMessage({ type: 'vaultListTrash' });
    assert.equal(lockedTrash.ok, false);
    if (!lockedTrash.ok) assert.equal(lockedTrash.code, 'locked');
  });

  it('vaultListTrash fails closed when vault locks mid-flight', async () => {
    const mock = createMockExt();
    const now = 1_700_000_000_000;
    const { userKey } = await seedUnlockedVault(mock, now);
    const encU = (s: string) => encryptV1(utf8ToBytes(s), userKey);

    await mock.ext.storage.local.set({
      [LOCAL_SYNC_CACHE]: {
        syncedAt: now,
        folders: [],
        ciphers: [
          {
            id: 'trash-1',
            type: 1,
            name: await encU('Midflight Secret'),
            deletedDate: '2026-12-20T08:00:00.000Z',
            login: { username: await encU('u@example.test'), password: await encU('p') },
          },
        ],
      },
    });

    const origGet = mock.ext.storage.local.get.bind(mock.ext.storage.local);
    let pauseNextSyncRead = false;
    let releaseRead: (() => void) | null = null;
    let pausedHitResolve: (() => void) | null = null;
    const pausedHit = new Promise<void>((resolve) => {
      pausedHitResolve = resolve;
    });

    mock.ext.storage.local.get = async (keys) => {
      const wantsCache =
        keys == null ||
        (Array.isArray(keys) ? keys.includes(LOCAL_SYNC_CACHE) : keys === LOCAL_SYNC_CACHE);
      if (pauseNextSyncRead && wantsCache) {
        pauseNextSyncRead = false;
        pausedHitResolve?.();
        await new Promise<void>((resolve) => {
          releaseRead = resolve;
        });
      }
      return origGet(keys);
    };

    const ctrl = createBackgroundController(
      mock.ext,
      (async () => jsonRes({})) as typeof fetch,
      { now: () => now },
    );

    pauseNextSyncRead = true;
    const listPromise = ctrl.handleVaultOpsMessage({ type: 'vaultListTrash' });
    await pausedHit;

    // Trigger lock while vaultListTrash is mid-flight, then resume the stalled read.
    const lockPromise = ctrl.handleMessage({ type: 'lock' });
    await new Promise((resolve) => setTimeout(resolve, 10));
    releaseRead!();
    await lockPromise;

    const res = await listPromise;
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, 'locked');
  });

  it('enforces master-password reprompt on setCipherMeta, saveCustomFields, and editOrgLogin', async () => {
    const now = 1_700_000_000_000;
    const mock = createMockExt();
    const password = 'Master-Test-Password-99!';
    const email = 'owner@example.test';
    const kdf = { kdf: 0 as const, iterations: 5000 };
    const mk = await deriveMasterKey(password, email, kdf);
    const stretched = await stretchMasterKey(mk);
    const userKey = randomBytes(64);
    const wrappedUserKey = await encryptV1(userKey, stretched);
    const { orgKey, wrappedPrivateKey, wrappedOrgKey } = await createWrappedOrgFixture(userKey);
    const orgProfile = {
      privateKey: wrappedPrivateKey,
      organizations: [{ id: 'org-1', name: 'Acme', status: 2, enabled: true, key: wrappedOrgKey }],
    };
    const orgCollections = [{ id: 'col-w', organizationId: 'org-1', readOnly: false, hidePasswords: false }];
    const encUser = (s: string) => encryptV1(utf8ToBytes(s), userKey);
    const encOrg = (s: string) => encryptV1(utf8ToBytes(s), orgKey);

    const personalRep: Record<string, unknown> = {
      id: 'p-rep',
      type: 1,
      reprompt: 1,
      favorite: false,
      folderId: null,
      name: await encUser('Protected Personal'),
      login: { username: await encUser('alice'), password: await encUser('pw') },
      fields: [],
    };
    const badRep: Record<string, unknown> = {
      id: 'p-bad-rep',
      type: 1,
      reprompt: 2,
      favorite: false,
      folderId: null,
      name: await encUser('Bad Reprompt'),
      login: { username: await encUser('alice'), password: await encUser('pw') },
    };
    const orgRep: Record<string, unknown> = {
      id: 'org-rep',
      type: 1,
      reprompt: 1,
      organizationId: 'org-1',
      collectionIds: ['col-w'],
      viewPassword: true,
      edit: true,
      name: await encOrg('Protected Shared'),
      login: { username: await encOrg('team'), password: await encOrg('shared-pw') },
      fields: [],
    };
    const byId = new Map<string, Record<string, unknown>>([
      ['p-rep', personalRep],
      ['p-bad-rep', badRep],
      ['org-rep', orgRep],
    ]);

    const account: StoredAccount = {
      serverUrl: BASE,
      email,
      kdf,
      wrappedUserKey,
      deviceId: 'dev-1',
      encryptedRefreshToken: null,
    };
    await mock.ext.storage.local.set({
      [LOCAL_ACCOUNT]: account,
      [LOCAL_SYNC_CACHE]: {
        syncedAt: now,
        ciphers: [personalRep, badRep, orgRep],
        profile: orgProfile,
        collections: orgCollections,
      },
    });
    await mock.ext.storage.session.set({
      userKeyB64: bytesToBase64(userKey),
      userKeyVersion: 1,
      accessToken: TOKEN,
      lockAt: now + 300_000,
      stayDuration: '12h',
    });

    const puts: string[] = [];
    const fetchImpl: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url.includes('/api/ciphers/')) {
        const id = url.split('/api/ciphers/')[1]!;
        return byId.has(id) ? jsonRes(byId.get(id)) : jsonRes({}, 404);
      }
      if (method === 'PUT' && url.includes('/api/ciphers/')) {
        const id = url.split('/api/ciphers/')[1]!;
        puts.push(id);
        return jsonRes({ id });
      }
      return jsonRes({});
    };

    const ctrl = createBackgroundController(mock.ext, fetchImpl, {
      now: () => now,
      repromptTtlMs: 60_000,
      repromptBackoffMs: [0],
    });

    // Unverified reprompt mutations fail closed with zero PUTs.
    const metaBlocked = await ctrl.handleVaultOpsMessage({
      type: 'vaultSetCipherMeta',
      itemId: 'p-rep',
      patch: { favorite: true },
    });
    assert.equal(metaBlocked.ok, false);
    if (!metaBlocked.ok) assert.equal(metaBlocked.code, 'reprompt_required');

    const fieldsBlocked = await ctrl.handleVaultOpsMessage({
      type: 'vaultSaveCustomFields',
      itemId: 'p-rep',
      fields: [{ name: 'PIN', value: '1234', type: FIELD_TYPE_HIDDEN }],
    });
    assert.equal(fieldsBlocked.ok, false);
    if (!fieldsBlocked.ok) assert.equal(fieldsBlocked.code, 'reprompt_required');

    const orgBlocked = await ctrl.handleVaultOpsMessage({
      type: 'vaultEditOrgLogin',
      itemId: 'org-rep',
      changes: { name: 'Tampered Shared' },
    });
    assert.equal(orgBlocked.ok, false);
    if (!orgBlocked.ok) assert.equal(orgBlocked.code, 'reprompt_required');

    const badMeta = await ctrl.handleVaultOpsMessage({
      type: 'vaultSetCipherMeta',
      itemId: 'p-bad-rep',
      patch: { favorite: true },
    });
    assert.equal(badMeta.ok, false);
    if (!badMeta.ok) assert.equal(badMeta.code, 'org_protection_invalid');
    assert.equal(puts.length, 0);

    // After verifyReprompt on p-rep, meta & custom fields succeed; org-rep still blocked.
    const verPersonal = await ctrl.handleItemMessage({
      type: 'verifyReprompt',
      itemId: 'p-rep',
      masterPassword: password,
    });
    assert.equal(verPersonal.ok, true);
    assert.equal(
      (await ctrl.handleVaultOpsMessage({ type: 'vaultSetCipherMeta', itemId: 'p-rep', patch: { favorite: true } })).ok,
      true,
    );
    assert.equal(
      (
        await ctrl.handleVaultOpsMessage({
          type: 'vaultSaveCustomFields',
          itemId: 'p-rep',
          fields: [{ name: 'Hint', value: 'blue', type: FIELD_TYPE_TEXT }],
        })
      ).ok,
      true,
    );
    const orgStillBlocked = await ctrl.handleVaultOpsMessage({
      type: 'vaultEditOrgLogin',
      itemId: 'org-rep',
      changes: { name: 'Still Blocked' },
    });
    assert.equal(orgStillBlocked.ok, false);
    if (!orgStillBlocked.ok) assert.equal(orgStillBlocked.code, 'reprompt_required');

    // After verifyReprompt on org-rep, editOrgLogin succeeds.
    const verOrg = await ctrl.handleItemMessage({
      type: 'verifyReprompt',
      itemId: 'org-rep',
      masterPassword: password,
    });
    assert.equal(verOrg.ok, true);
    assert.equal(
      (
        await ctrl.handleVaultOpsMessage({
          type: 'vaultEditOrgLogin',
          itemId: 'org-rep',
          changes: { name: 'Renamed Shared' },
        })
      ).ok,
      true,
    );
    assert.deepEqual(puts, ['p-rep', 'p-rep', 'org-rep']);
  });

  it('enforces revisionDate conflict checks on setCipherMeta, saveCustomFields, and editOrgLogin', async () => {
    const now = Date.now();
    const rev1 = '2027-01-01T12:00:00.000000Z';
    const rev2 = '2027-01-01T12:05:00.000000Z';
    const mock = createMockExt();
    const userKey = randomBytes(64);
    const { orgKey, wrappedPrivateKey, wrappedOrgKey } = await createWrappedOrgFixture(userKey);
    const encName = await encryptV1(utf8ToBytes('Shared Login'), orgKey);
    const orgProfile = {
      privateKey: wrappedPrivateKey,
      organizations: [{ id: 'org-1', name: 'Acme', status: 2, enabled: true, key: wrappedOrgKey }],
    };
    const orgCollections = [
      { id: 'col-w', organizationId: 'org-1', readOnly: false, hidePasswords: false },
    ];

    const personal: Record<string, unknown> = {
      id: 'p-1',
      type: 1,
      favorite: false,
      folderId: null,
      fields: [],
      revisionDate: rev1,
    };
    const repItem: Record<string, unknown> = {
      id: 'p-rep',
      type: 1,
      favorite: false,
      folderId: null,
      reprompt: 1,
      fields: [],
      revisionDate: rev1,
    };
    const legacyItem: Record<string, unknown> = {
      id: 'p-legacy',
      type: 1,
      favorite: false,
      folderId: null,
      fields: [],
    };
    const orgItem: Record<string, unknown> = {
      id: 'org-1-item',
      type: 1,
      organizationId: 'org-1',
      collectionIds: ['col-w'],
      viewPassword: true,
      edit: true,
      name: encName,
      login: {},
      fields: [],
      revisionDate: rev1,
    };

    await mock.ext.storage.local.set({
      [LOCAL_ACCOUNT]: {
        serverUrl: BASE,
        email: 'owner@example.test',
        kdf: { kdf: 0, iterations: 600_000 },
        wrappedUserKey: 'mock-wrapped',
        deviceId: 'dev-1',
        encryptedRefreshToken: null,
      },
      [LOCAL_SYNC_CACHE]: {
        syncedAt: now,
        ciphers: [personal, repItem, legacyItem, orgItem],
        profile: orgProfile,
        collections: orgCollections,
      },
    });
    await mock.ext.storage.session.set({
      userKeyB64: bytesToBase64(userKey),
      userKeyVersion: 1,
      accessToken: TOKEN,
      lockAt: now + 60_000,
      stayDuration: '12h',
    });

    const serverById = new Map<string, Record<string, unknown>>([
      ['p-1', { ...personal }],
      ['p-rep', { ...repItem, revisionDate: rev2 }],
      ['p-legacy', { ...legacyItem }],
      ['org-1-item', { ...orgItem }],
    ]);
    const puts: string[] = [];
    let syncs = 0;

    const ctrl = createBackgroundController(
      mock.ext,
      (async (input, init) => {
        const url = String(input);
        const method = init?.method ?? 'GET';
        if (url.endsWith('/api/sync')) {
          syncs += 1;
          return jsonRes({
            ciphers: [...serverById.values()],
            profile: orgProfile,
            collections: orgCollections,
          });
        }
        const m = /\/api\/ciphers\/([^/]+)$/.exec(url);
        if (m && method === 'GET') {
          const found = serverById.get(decodeURIComponent(m[1]!));
          return found ? jsonRes(found) : jsonRes({}, 404);
        }
        if (m && method === 'PUT') {
          const id = decodeURIComponent(m[1]!);
          puts.push(id);
          const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
          serverById.set(id, { ...body, revisionDate: rev2 });
          return jsonRes({ id });
        }
        return jsonRes({}, 404);
      }) as typeof fetch,
      { now: () => now },
    );

    // Matching revisionDate succeeds across all three routes.
    assert.deepEqual(
      await ctrl.handleVaultOpsMessage({
        type: 'vaultSetCipherMeta',
        itemId: 'p-1',
        patch: { favorite: true },
        expectedRevisionDate: rev1,
      }),
      { ok: true, id: 'p-1' },
    );
    assert.deepEqual(
      await ctrl.handleVaultOpsMessage({
        type: 'vaultSaveCustomFields',
        itemId: 'p-1',
        fields: [{ name: 'Tag', value: 'ops', type: FIELD_TYPE_TEXT }],
        options: { expectedRevisionDate: rev2 },
      }),
      { ok: true, id: 'p-1', fieldCount: 1 },
    );
    assert.deepEqual(
      await ctrl.handleVaultOpsMessage({
        type: 'vaultEditOrgLogin',
        itemId: 'org-1-item',
        changes: { name: 'Shared Login v2' },
        expectedRevisionDate: rev1,
      }),
      { ok: true, id: 'org-1-item' },
    );
    assert.deepEqual(puts, ['p-1', 'p-1', 'org-1-item']);

    // Reprompt gate runs before conflict check (zero PUT, zero sync).
    const syncsBeforeRep = syncs;
    const repMeta = await ctrl.handleVaultOpsMessage({
      type: 'vaultSetCipherMeta',
      itemId: 'p-rep',
      patch: { favorite: true },
      expectedRevisionDate: rev1,
    });
    assert.equal(repMeta.ok, false);
    if (!repMeta.ok) assert.equal(repMeta.code, 'reprompt_required');
    assert.equal(puts.length, 3);
    assert.equal(syncs, syncsBeforeRep);

    // Server changed elsewhere -> all three routes abort PUT, sync, and return conflict.
    const rev3 = '2027-01-01T12:10:00.000000Z';
    serverById.set('p-1', { ...serverById.get('p-1')!, revisionDate: rev3 });
    serverById.set('org-1-item', { ...serverById.get('org-1-item')!, revisionDate: rev3 });

    const pSnap = structuredClone(serverById.get('p-1'));
    const orgSnap = structuredClone(serverById.get('org-1-item'));

    const metaConflict = await ctrl.handleVaultOpsMessage({
      type: 'vaultSetCipherMeta',
      itemId: 'p-1',
      patch: { favorite: false },
    });
    assert.equal(metaConflict.ok, false);
    if (!metaConflict.ok) {
      assert.equal(metaConflict.code, 'conflict');
      assert.match(metaConflict.error, /changed on another device/i);
    }

    const fieldsConflict = await ctrl.handleVaultOpsMessage({
      type: 'vaultSaveCustomFields',
      itemId: 'p-1',
      fields: [{ name: 'Tag', value: 'stale', type: FIELD_TYPE_TEXT }],
      options: { expectedRevisionDate: rev1 },
    });
    assert.equal(fieldsConflict.ok, false);
    if (!fieldsConflict.ok) {
      assert.equal(fieldsConflict.code, 'conflict');
      assert.match(fieldsConflict.error, /changed on another device/i);
    }

    const orgConflict = await ctrl.handleVaultOpsMessage({
      type: 'vaultEditOrgLogin',
      itemId: 'org-1-item',
      changes: { name: 'Stale Shared Name' },
      expectedRevisionDate: rev2,
    });
    assert.equal(orgConflict.ok, false);
    if (!orgConflict.ok) {
      assert.equal(orgConflict.code, 'conflict');
      assert.match(orgConflict.error, /changed on another device/i);
    }

    assert.equal(puts.length, 3);
    assert.ok(syncs >= syncsBeforeRep + 3);
    assert.deepEqual(serverById.get('p-1'), pSnap);
    assert.deepEqual(serverById.get('org-1-item'), orgSnap);

    // Missing revisionDate degrades safely on legacy fixtures.
    assert.deepEqual(
      await ctrl.handleVaultOpsMessage({
        type: 'vaultSetCipherMeta',
        itemId: 'p-legacy',
        patch: { favorite: true },
      }),
      { ok: true, id: 'p-legacy' },
    );
    assert.deepEqual(puts, ['p-1', 'p-1', 'org-1-item', 'p-legacy']);
  });
});
