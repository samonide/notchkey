import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { createBackgroundController } from '../src/background/controller.js';
import { bytesToBase64, randomBytes, toArrayBuffer, utf8ToBytes } from '../src/crypto/bytes.js';
import { decryptCustomField, FIELD_TYPE_HIDDEN } from '../src/crypto/custom-fields.js';
import { decryptV1String, encryptV1 } from '../src/crypto/enc-v1.js';
import { LOCAL_ACCOUNT, LOCAL_SYNC_CACHE } from '../src/platform/storage-keys.js';
import type { WebExtApi } from '../src/platform/ext.js';
import type { StoredAccount } from '../src/types/vault.js';

const BASE = 'https://vault.example.test';
const TOKEN = 'sync-collections-token-abc';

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

async function seedUnlockedAccount(mock: ReturnType<typeof createMockExt>, now: number) {
  const userKey = randomBytes(64);
  const account: StoredAccount = {
    serverUrl: BASE,
    email: 'owner@example.test',
    kdf: { kdf: 0, iterations: 600_000 },
    wrappedUserKey: 'mock-wrapped',
    deviceId: 'dev-1',
    encryptedRefreshToken: null,
  };
  await mock.ext.storage.local.set({ [LOCAL_ACCOUNT]: account });
  await mock.ext.storage.session.set({
    userKeyB64: bytesToBase64(userKey),
    userKeyVersion: 1,
    accessToken: TOKEN,
    lockAt: now + 60_000,
    stayDuration: '12h',
  });
  return { userKey };
}

describe('sync collections cache persistence and org access enforcement', () => {
  it('persists sanitized minimal collections into LOCAL_SYNC_CACHE and drops malformed entries', async () => {
    const now = Date.now();
    const mock = createMockExt();
    await seedUnlockedAccount(mock, now);

    let syncPayload: Record<string, unknown> = {
      ciphers: [],
      profile: {},
      collections: [
        {
          id: 'col-w',
          organizationId: 'org-1',
          readOnly: false,
          hidePasswords: false,
          name: '2.should-not-be-stored',
          externalId: 'ext-123',
        },
        // Duplicate with stricter flag: stricter permission must win.
        {
          id: 'col-dup',
          organizationId: 'org-1',
          readOnly: false,
          hidePasswords: false,
        },
        {
          id: 'col-dup',
          organizationId: 'org-1',
          readOnly: true,
          hidePasswords: true,
        },
        // Missing/non-boolean permission flags must fail closed to true.
        {
          id: 'col-missing-flags',
          organizationId: 'org-1',
        },
        {
          id: 'col-bad-flags',
          organizationId: 'org-1',
          readOnly: 'false',
          hidePasswords: 0,
        },
        // Malformed entries must be dropped.
        null,
        { id: '', organizationId: 'org-1', readOnly: false, hidePasswords: false },
        { id: 'col-no-org', readOnly: false, hidePasswords: false },
      ],
    };

    const ctrl = createBackgroundController(
      mock.ext,
      (async (input) => {
        if (String(input).endsWith('/api/sync')) return jsonRes(syncPayload);
        return jsonRes({}, 404);
      }) as typeof fetch,
      { now: () => now },
    );

    const syncRes = await ctrl.handleMessage({ type: 'sync' });
    assert.equal(syncRes.ok, true);

    const cached = mock.local.get(LOCAL_SYNC_CACHE) as { collections?: unknown };
    assert.deepEqual(cached.collections, [
      { id: 'col-w', organizationId: 'org-1', readOnly: false, hidePasswords: false },
      { id: 'col-dup', organizationId: 'org-1', readOnly: true, hidePasswords: true },
      { id: 'col-missing-flags', organizationId: 'org-1', readOnly: true, hidePasswords: true },
      { id: 'col-bad-flags', organizationId: 'org-1', readOnly: true, hidePasswords: true },
    ]);
    assert.equal(JSON.stringify(cached.collections).includes('should-not-be-stored'), false);
    assert.equal(JSON.stringify(cached.collections).includes('externalId'), false);

    // Malformed non-array collections omits the key cleanly on subsequent sync.
    syncPayload = { ciphers: [], profile: {}, collections: { bad: true } };
    assert.equal((await ctrl.handleMessage({ type: 'sync' })).ok, true);
    const updated = mock.local.get(LOCAL_SYNC_CACHE) as Record<string, unknown>;
    assert.equal('collections' in updated, false);
  });

  it('uses synced collections for vaultCreateOrgLogin, vaultEditOrgLogin, and vaultSaveCustomFields', async () => {
    const now = Date.now();
    const mock = createMockExt();
    const { userKey } = await seedUnlockedAccount(mock, now);
    const { orgKey, wrappedPrivateKey, wrappedOrgKey } = await createWrappedOrgFixture(userKey);
    const encOldPw = await encryptV1(utf8ToBytes('OrgPw-Initial-1!'), orgKey);
    const encName = await encryptV1(utf8ToBytes('Shared Portal'), orgKey);

    const orgProfile = {
      privateKey: wrappedPrivateKey,
      organizations: [{ id: 'org-1', name: 'Acme', status: 2, enabled: true, key: wrappedOrgKey }],
    };
    let syncedCollections: unknown = [
      { id: 'col-w', organizationId: 'org-1', readOnly: false, hidePasswords: false },
      { id: 'col-ro', organizationId: 'org-1', readOnly: true, hidePasswords: false },
      { id: 'col-hp', organizationId: 'org-1', readOnly: false, hidePasswords: true },
    ];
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
    let lastCreateBody: Record<string, unknown> | null = null;
    let lastPutBody: Record<string, unknown> | null = null;

    const ctrl = createBackgroundController(
      mock.ext,
      (async (input, init) => {
        const url = String(input);
        const method = init?.method ?? 'GET';
        if (url.endsWith('/api/sync')) {
          return jsonRes({
            ciphers: [],
            profile: orgProfile,
            ...(syncedCollections !== undefined ? { collections: syncedCollections } : {}),
          });
        }
        if (url.endsWith('/api/ciphers/create') && method === 'POST') {
          lastCreateBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
          return jsonRes({ id: 'org-new-1' });
        }
        if (url.endsWith('/api/ciphers/org-c1') && method === 'GET') {
          return jsonRes(currentCipher);
        }
        if (url.endsWith('/api/ciphers/org-c1') && method === 'PUT') {
          lastPutBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
          return jsonRes({ id: 'org-c1' });
        }
        return jsonRes({}, 404);
      }) as typeof fetch,
      { now: () => now },
    );

    assert.equal((await ctrl.handleMessage({ type: 'sync' })).ok, true);

    // Writable collection: create, edit, and custom fields succeed across sync cycles.
    const createRes = await ctrl.handleVaultOpsMessage({
      type: 'vaultCreateOrgLogin',
      draft: { organizationId: 'org-1', collectionIds: ['col-w'], name: 'Created Shared' },
    });
    assert.deepEqual(createRes, { ok: true, id: 'org-new-1' });
    const createdName = (lastCreateBody!.cipher as { name: string }).name;
    assert.equal(await decryptV1String(createdName, orgKey), 'Created Shared');
    await assert.rejects(() => decryptV1String(createdName, userKey));

    const editRes = await ctrl.handleVaultOpsMessage({
      type: 'vaultEditOrgLogin',
      itemId: 'org-c1',
      changes: { name: 'Edited Shared', password: 'OrgPw-Updated-2!' },
    });
    assert.deepEqual(editRes, { ok: true, id: 'org-c1' });
    assert.equal(await decryptV1String(lastPutBody!.name as string, orgKey), 'Edited Shared');
    assert.equal(
      await decryptV1String((lastPutBody!.login as { password: string }).password, orgKey),
      'OrgPw-Updated-2!',
    );

    const cfRes = await ctrl.handleVaultOpsMessage({
      type: 'vaultSaveCustomFields',
      itemId: 'org-c1',
      fields: [{ name: 'API Token', value: 'OrgFieldSecret-9!', type: FIELD_TYPE_HIDDEN }],
    });
    assert.deepEqual(cfRes, { ok: true, id: 'org-c1', fieldCount: 1 });
    const encFields = lastPutBody!.fields as Array<{ name: string; value: string; type: number }>;
    assert.equal((await decryptCustomField(encFields[0]!, orgKey)).value, 'OrgFieldSecret-9!');
    await assert.rejects(() => decryptCustomField(encFields[0]!, userKey));

    // Read-only collection refuses create, edit, and custom fields.
    const roCreate = await ctrl.handleVaultOpsMessage({
      type: 'vaultCreateOrgLogin',
      draft: { organizationId: 'org-1', collectionIds: ['col-ro'], name: 'Denied' },
    });
    assert.equal(roCreate.ok, false);
    if (!roCreate.ok) assert.equal(roCreate.code, 'org_collection_read_only');

    currentCipher = { ...currentCipher, collectionIds: ['col-ro'] };
    const roEdit = await ctrl.handleVaultOpsMessage({
      type: 'vaultEditOrgLogin',
      itemId: 'org-c1',
      changes: { name: 'Denied Edit' },
    });
    assert.equal(roEdit.ok, false);
    if (!roEdit.ok) assert.equal(roEdit.code, 'org_cipher_read_only');

    const roCf = await ctrl.handleVaultOpsMessage({
      type: 'vaultSaveCustomFields',
      itemId: 'org-c1',
      fields: [{ name: 'Key', value: 'Val', type: FIELD_TYPE_HIDDEN }],
    });
    assert.equal(roCf.ok, false);
    if (!roCf.ok) assert.equal(roCf.code, 'org_cipher_read_only');

    // hidePasswords collection blocks password edits and custom fields, allows non-secret name edit.
    currentCipher = { ...currentCipher, collectionIds: ['col-hp'] };
    const hpEdit = await ctrl.handleVaultOpsMessage({
      type: 'vaultEditOrgLogin',
      itemId: 'org-c1',
      changes: { password: 'ForbiddenPassword!' },
    });
    assert.equal(hpEdit.ok, false);
    if (!hpEdit.ok) assert.equal(hpEdit.code, 'org_password_hidden');

    const hpCf = await ctrl.handleVaultOpsMessage({
      type: 'vaultSaveCustomFields',
      itemId: 'org-c1',
      fields: [{ name: 'Key', value: 'Val', type: FIELD_TYPE_HIDDEN }],
    });
    assert.equal(hpCf.ok, false);
    if (!hpCf.ok) assert.equal(hpCf.code, 'org_password_hidden');

    const hpNameOk = await ctrl.handleVaultOpsMessage({
      type: 'vaultEditOrgLogin',
      itemId: 'org-c1',
      changes: { name: 'Non-Secret Rename' },
    });
    assert.deepEqual(hpNameOk, { ok: true, id: 'org-c1' });
    assert.equal((lastPutBody!.login as { password: string }).password, encOldPw);

    // Tampered/missing collections fail closed.
    syncedCollections = undefined;
    assert.equal((await ctrl.handleMessage({ type: 'sync' })).ok, true);
    const missingCols = await ctrl.handleVaultOpsMessage({
      type: 'vaultCreateOrgLogin',
      draft: { organizationId: 'org-1', collectionIds: ['col-w'], name: 'MissingCols' },
    });
    assert.equal(missingCols.ok, false);
    if (!missingCols.ok) assert.equal(missingCols.code, 'org_collection_read_only');
  });

  it('clears cached collections on signOut and resetLocal', async () => {
    const now = Date.now();
    for (const action of ['signOut', 'resetLocal'] as const) {
      const mock = createMockExt();
      await seedUnlockedAccount(mock, now);
      const ctrl = createBackgroundController(
        mock.ext,
        (async (input) => {
          if (String(input).endsWith('/api/sync')) {
            return jsonRes({
              ciphers: [],
              profile: {},
              collections: [
                { id: 'col-w', organizationId: 'org-1', readOnly: false, hidePasswords: false },
              ],
            });
          }
          return jsonRes({}, 404);
        }) as typeof fetch,
        { now: () => now },
      );

      assert.equal((await ctrl.handleMessage({ type: 'sync' })).ok, true);
      assert.ok((mock.local.get(LOCAL_SYNC_CACHE) as { collections?: unknown[] })?.collections?.length === 1);

      const wiped = await ctrl.handleMessage({ type: action });
      assert.equal(wiped.ok, true, `${action} should succeed`);
      assert.equal(mock.local.has(LOCAL_SYNC_CACHE), false, `${action} must wipe LOCAL_SYNC_CACHE`);
    }
  });
});
