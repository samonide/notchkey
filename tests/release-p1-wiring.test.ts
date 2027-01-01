import assert from 'node:assert/strict';
import fs from 'node:fs';
import { describe, it } from 'node:test';
import { createBackgroundController } from '../src/background/controller.js';
import { bytesToBase64, randomBytes, utf8ToBytes } from '../src/crypto/bytes.js';
import { decryptV1String, encryptV1 } from '../src/crypto/enc-v1.js';
import { decryptFolderName, encryptFolderName } from '../src/crypto/folders.js';
import { unwrapCipherKey, type UnwrappedUserKey } from '../src/crypto/vault.js';
import { LOCAL_ACCOUNT, LOCAL_SYNC_CACHE } from '../src/platform/storage-keys.js';
import type { WebExtApi } from '../src/platform/ext.js';
import type { StoredAccount } from '../src/types/vault.js';
import { makeV2UserKey } from './v2-account-keys.js';

const BASE = 'https://vault.example.test';
const TOKEN = 'release-p1-token-xyz';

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

async function seedUnlockedVault(
  mock: ReturnType<typeof createMockExt>,
  now: number,
  opts?: {
    userKey?: UnwrappedUserKey;
    accessToken?: string | null;
    ciphers?: Array<Record<string, unknown>>;
    folders?: Array<Record<string, unknown>>;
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
      ...(opts?.folders ? { folders: opts.folders } : {}),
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

describe('v3 release P1 runtime wiring', () => {
  it('importCommit executes end-to-end with default controller handlers and fails closed when locked', async () => {
    const now = Date.now();
    const mock = createMockExt();
    const importSecret = 'ImportedPass!2027-Alpha';

    // Locked check with zero callback overrides.
    const lockedCtrl = createBackgroundController(mock.ext, (async () => {
      throw new Error('must not fetch when locked');
    }) as typeof fetch, { now: () => now });
    const lockedRes = await lockedCtrl.handleToolMessage({
      type: 'importCommit',
      format: 'bitwarden-csv',
      raw: `folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nWork,0,login,Portal,note,,0,https://portal.example.test/,ada@example.test,${importSecret},\n`,
    });
    assert.equal(lockedRes.ok, false);
    if (!lockedRes.ok) assert.equal(lockedRes.reason, 'locked');

    // Unlocked default handler flow (zero injected createImportFolder/createImportItem).
    const { userKey } = await seedUnlockedVault(mock, now);
    const createdFolders: Array<Record<string, unknown>> = [];
    const createdCiphers: Array<Record<string, unknown>> = [];

    const ctrl = createBackgroundController(
      mock.ext,
      (async (input, init) => {
        const url = String(input);
        const method = init?.method ?? 'GET';
        if (url.endsWith('/api/sync')) return jsonRes({ ciphers: [], profile: {}, folders: [] });
        if (url.endsWith('/api/folders') && method === 'POST') {
          const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
          createdFolders.push(body);
          return jsonRes({ id: 'fld-imp-1', name: body.name });
        }
        if (url.endsWith('/api/ciphers') && method === 'POST') {
          const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
          createdCiphers.push(body);
          return jsonRes({ id: 'c-imp-1' });
        }
        return jsonRes({}, 404);
      }) as typeof fetch,
      { now: () => now },
    );

    const res = await ctrl.handleToolMessage({
      type: 'importCommit',
      format: 'bitwarden-csv',
      raw: `folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nWork,0,login,Portal,note,,0,https://portal.example.test/,ada@example.test,${importSecret},\n`,
    });
    assert.equal(res.ok, true);
    if (!res.ok || !('result' in res)) return;
    assert.equal(res.result.folderCreatedCount, 1);
    assert.equal(res.result.createdCount, 1);
    assert.equal(res.result.failedCount, 0);

    // Encrypted ciphertext only on the wire.
    assert.equal(JSON.stringify(createdFolders).includes('Work'), false);
    assert.equal(JSON.stringify(createdCiphers).includes(importSecret), false);
    assert.equal(
      await decryptFolderName(String(createdFolders[0]!.name), userKey),
      'Work',
    );
    const cipher = createdCiphers[0]!;
    assert.equal(cipher.folderId, 'fld-imp-1');
    const itemKey = await unwrapCipherKey(String(cipher.key), userKey);
    assert.equal(
      await decryptV1String(String((cipher.login as { password: string }).password), itemKey),
      importSecret,
    );
  });

  it('hygieneExecuteMerge executes save-before-trash with default controller handlers and never trashes on save error', async () => {
    const now = Date.now();
    const mock = createMockExt();
    const pw = 'DupPass!2027-Shared';

    // Locked check with zero overrides.
    const lockedCtrl = createBackgroundController(mock.ext, (async () => {
      throw new Error('must not fetch when locked');
    }) as typeof fetch, { now: () => now });
    const lockedRes = await lockedCtrl.handleToolMessage({
      type: 'hygieneExecuteMerge',
      confirmed: true,
      keepId: 'dup-1',
      removeIds: ['dup-2'],
    });
    assert.equal(lockedRes.ok, false);
    if (!lockedRes.ok) assert.equal(lockedRes.reason, 'locked');

    const userKey: UnwrappedUserKey = { version: 1, rawKey: randomBytes(64) };
    const enc = (s: string) => encryptV1(utf8ToBytes(s), userKey.rawKey);
    const rawPrimary: Record<string, unknown> = {
      id: 'dup-1',
      type: 1,
      favorite: true,
      unknownKeep: { keep: 'yes' },
      attachments: [{ id: 'att-1' }],
      name: await enc('Site A'),
      notes: await enc('Primary note'),
      login: {
        username: await enc('ada@example.test'),
        password: await enc(pw),
        totp: null,
        uris: [{ uri: await enc('https://site.example.test/login'), match: 0 }],
        fido2Credentials: [{ credentialId: 'pk-keep' }],
      },
    };
    const rawDup: Record<string, unknown> = {
      id: 'dup-2',
      type: 1,
      name: await enc('Site A Copy'),
      notes: null,
      login: {
        username: await enc('ada@example.test'),
        password: await enc(pw),
        totp: await enc('JBSWY3DPEHPK3PXP'),
        uris: [{ uri: await enc('https://site.example.test/login'), match: 0 }],
      },
    };

    await seedUnlockedVault(mock, now, { userKey, ciphers: [rawPrimary, rawDup] });

    const opsOrder: string[] = [];
    let putStatus = 500;
    let savedPutBody: Record<string, unknown> | null = null;

    const ctrl = createBackgroundController(
      mock.ext,
      (async (input, init) => {
        const url = String(input);
        const method = init?.method ?? 'GET';
        if (url.endsWith('/api/sync')) {
          return jsonRes({ ciphers: [rawPrimary, rawDup], profile: {} });
        }
        if (url.endsWith('/api/ciphers/dup-1') && method === 'GET') {
          return jsonRes(rawPrimary);
        }
        if (url.endsWith('/api/ciphers/dup-1') && method === 'PUT') {
          opsOrder.push('save');
          if (putStatus >= 400) return jsonRes({ message: 'error' }, putStatus);
          savedPutBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
          return jsonRes({ id: 'dup-1' });
        }
        if (url.endsWith('/api/ciphers/dup-2/delete') && method === 'PUT') {
          opsOrder.push('trash');
          return new Response(null, { status: 204 });
        }
        return jsonRes({}, 404);
      }) as typeof fetch,
      { now: () => now },
    );

    // Save failure must NEVER trash dup-2.
    const failRes = await ctrl.handleToolMessage({
      type: 'hygieneExecuteMerge',
      confirmed: true,
      keepId: 'dup-1',
      removeIds: ['dup-2'],
    });
    assert.equal(failRes.ok, false);
    if (!failRes.ok) assert.equal(failRes.reason, 'save_failed');
    assert.deepEqual(opsOrder, ['save']);

    // Save success merges TOTP, preserves unknown fields/attachments/passkeys, then trashes dup-2.
    opsOrder.length = 0;
    putStatus = 200;
    const okRes = await ctrl.handleToolMessage({
      type: 'hygieneExecuteMerge',
      confirmed: true,
      keepId: 'dup-1',
      removeIds: ['dup-2'],
    });
    assert.equal(okRes.ok, true);
    if (!okRes.ok || !('mergeResult' in okRes)) return;
    assert.equal(okRes.mergeResult.saved, true);
    assert.deepEqual(okRes.mergeResult.trashedIds, ['dup-2']);
    assert.deepEqual(opsOrder, ['save', 'trash']);
    assert.deepEqual(savedPutBody!.unknownKeep, { keep: 'yes' });
    assert.deepEqual(savedPutBody!.attachments, [{ id: 'att-1' }]);
    assert.deepEqual(
      (savedPutBody!.login as Record<string, unknown>).fido2Credentials,
      [{ credentialId: 'pk-keep' }],
    );
    assert.equal(
      await decryptV1String(
        String((savedPutBody!.login as { totp: string }).totp),
        userKey.rawKey,
      ),
      'JBSWY3DPEHPK3PXP',
    );
  });

  it('syncs encrypted folders, decrypts V1 and V2 via vaultListFolders, wipes on sign-out, and hydrates popup openVaultOps', async () => {
    const indexSrc = fs.readFileSync('src/background/index.ts', 'utf8');
    const guardIdx = indexSrc.indexOf('isAllowedSender(sender,');
    const listIdx = indexSrc.indexOf("'vaultListFolders'");
    assert.ok(guardIdx > 0 && listIdx > 0 && indexSrc.indexOf('VAULT_OPS_REQUEST_TYPES.has') > guardIdx);

    const popupSrc = fs.readFileSync('src/popup/index.ts', 'utf8');
    assert.ok(popupSrc.includes("sendVaultOps({ type: 'vaultListFolders' })"));
    assert.ok(popupSrc.includes('hydrateVaultOpsFolders(visit)'));

    for (const userKey of [
      { version: 1 as const, rawKey: randomBytes(64) },
      { version: 2 as const, rawKey: makeV2UserKey() },
    ]) {
      const now = Date.now();
      const mock = createMockExt();

      // Locked vaultListFolders fails closed.
      const lockedCtrl = createBackgroundController(mock.ext, (async () => jsonRes({})) as typeof fetch, {
        now: () => now,
      });
      const lockedList = await lockedCtrl.handleVaultOpsMessage({ type: 'vaultListFolders' });
      assert.equal(lockedList.ok, false);
      if (!lockedList.ok) assert.equal(lockedList.code, 'locked');

      const encWork = await encryptFolderName('Work', userKey);
      const encPersonal = await encryptFolderName('Personal', userKey);
      const seededFolders =
        userKey.version === 2
          ? [
              { id: 'f-1', name: encWork },
              { id: 'f-bad', name: '7.not-valid-cose' },
              { id: 'f-2', name: encPersonal },
            ]
          : undefined;

      await seedUnlockedVault(mock, now, { userKey, accessToken: TOKEN, folders: seededFolders });

      const ctrl = createBackgroundController(
        mock.ext,
        (async (input) => {
          if (String(input).endsWith('/api/sync')) {
            return jsonRes({
              ciphers: [],
              profile: {},
              folders: [
                { id: 'f-1', name: encWork, extraIgnored: 'drop-me' },
                { id: 'f-1', name: 'duplicate-should-drop' },
                { id: 'f-bad', name: '2.not-valid-base64' },
                { id: '  ', name: encPersonal },
                null,
                { id: 'f-2', name: encPersonal },
              ],
            });
          }
          return jsonRes({}, 404);
        }) as typeof fetch,
        { now: () => now },
      );

      if (userKey.version === 1) {
        assert.equal((await ctrl.handleMessage({ type: 'sync' })).ok, true);
        const cached = mock.local.get(LOCAL_SYNC_CACHE) as { folders?: Array<Record<string, unknown>> };
        assert.deepEqual(cached.folders, [
          { id: 'f-1', name: encWork },
          { id: 'f-bad', name: '2.not-valid-base64' },
          { id: 'f-2', name: encPersonal },
        ]);
        assert.equal(JSON.stringify(cached.folders).includes('Work'), false);
        assert.equal(JSON.stringify(cached.folders).includes('extraIgnored'), false);
      }

      // Works offline when unlocked (even with accessToken cleared).
      await mock.ext.storage.session.set({ accessToken: null });
      const listed = await ctrl.handleVaultOpsMessage({ type: 'vaultListFolders' });
      assert.deepEqual(listed, {
        ok: true,
        folders: [
          { id: 'f-1', name: 'Work' },
          { id: 'f-2', name: 'Personal' },
        ],
      });

      // Sign-out wipes cached folders completely.
      assert.equal((await ctrl.handleMessage({ type: 'signOut' })).ok, true);
      assert.equal(mock.local.has(LOCAL_SYNC_CACHE), false);
    }
  });
});
