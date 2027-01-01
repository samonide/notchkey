import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { createVaultOpsController, type VaultOpsSession } from '../src/background/vault-ops.js';
import { randomBytes, utf8ToBytes } from '../src/crypto/bytes.js';
import { decryptV1String, encryptV1 } from '../src/crypto/enc-v1.js';
import { decryptCustomField, FIELD_TYPE_HIDDEN, FIELD_TYPE_TEXT } from '../src/crypto/custom-fields.js';
import { decryptFolderName } from '../src/crypto/folders.js';
import type { OrgCollectionAccess } from '../src/crypto/org-save.js';
import type { UnwrappedUserKey } from '../src/crypto/vault.js';
import { makeV2UserKey } from './v2-account-keys.js';

const BASE = 'https://vault.example.test';
const TOKEN = 'bearer-token-secret-xyz';

const makeV1Key = (): UnwrappedUserKey => ({ version: 1, rawKey: randomBytes(64) });
const makeV2Key = (): UnwrappedUserKey => ({ version: 2, rawKey: makeV2UserKey() });

const jsonRes = (data: unknown, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json' },
  });

const testRegDomain = (host: string): string | null => {
  const parts = host.toLowerCase().split('.');
  if (parts.length <= 2) return host.toLowerCase();
  const tail2 = parts.slice(-2).join('.');
  return tail2 === 'example.test' ? parts.slice(-3).join('.') : tail2;
};

describe('Wave 3 unified vault-ops background controller', () => {
  it('refuses every write operation when locked', async () => {
    let fetchCount = 0;
    const ops = createVaultOpsController({
      getSession: async () => null,
      fetch: (async () => {
        fetchCount++;
        return jsonRes({});
      }) as typeof fetch,
    });

    assert.deepEqual(await ops.trashCipher('c1'), { ok: false, code: 'locked' });
    assert.deepEqual(await ops.restoreCipher('c1'), { ok: false, code: 'locked' });
    assert.deepEqual(await ops.permanentDeleteCipher('c1', { confirmed: true }), { ok: false, code: 'locked' });
    assert.deepEqual(await ops.createFolder('Work'), { ok: false, code: 'locked' });
    assert.deepEqual(await ops.renameFolder('f1', 'Home'), { ok: false, code: 'locked' });
    assert.deepEqual(await ops.deleteFolder('f1', { confirmed: true }), { ok: false, code: 'locked' });
    assert.deepEqual(await ops.setCipherMeta('c1', { favorite: true }), { ok: false, code: 'locked' });
    assert.deepEqual(await ops.saveCustomFields('c1', []), { ok: false, code: 'locked' });
    assert.deepEqual(
      await ops.createOrgLogin({ organizationId: 'org1', collectionIds: ['col1'], name: 'Shared' }),
      { ok: false, code: 'locked' },
    );
    assert.deepEqual(await ops.editOrgLogin('c1', { name: 'Updated' }), { ok: false, code: 'locked' });
    assert.equal(fetchCount, 0);
  });

  it('enforces confirmation gates on permanentDeleteCipher and deleteFolder and syncs after writes', async () => {
    const session: VaultOpsSession = { serverUrl: BASE, accessToken: TOKEN, userKey: makeV1Key() };
    const calls: Array<{ method: string; url: string }> = [];
    let syncCount = 0;

    const ops = createVaultOpsController({
      getSession: async () => session,
      syncAfterWrite: async () => {
        syncCount++;
      },
      fetch: (async (input, init) => {
        const url = String(input);
        const method = init?.method ?? 'GET';
        calls.push({ method, url });
        if (url.endsWith('/restore')) return jsonRes({ id: 'c1', deletedDate: null });
        return new Response(null, { status: 204 });
      }) as typeof fetch,
    });

    assert.deepEqual(await ops.permanentDeleteCipher('c1'), { ok: false, code: 'confirmation_required' });
    assert.deepEqual(await ops.permanentDeleteCipher('c1', { confirmed: false }), { ok: false, code: 'confirmation_required' });
    assert.deepEqual(await ops.deleteFolder('f1'), { ok: false, code: 'confirmation_required' });
    assert.equal(calls.length, 0);

    assert.deepEqual(await ops.trashCipher('c1'), { ok: true });
    const restored = await ops.restoreCipher('c1');
    assert.equal(restored.ok, true);
    assert.deepEqual(await ops.permanentDeleteCipher('c1', { confirmed: true }), { ok: true });
    assert.deepEqual(await ops.deleteFolder('f1', { confirmed: true }), { ok: true });
    assert.equal(syncCount, 4);
    assert.deepEqual(
      calls.map((c) => [c.method, c.url]),
      [
        ['PUT', `${BASE}/api/ciphers/c1/delete`],
        ['PUT', `${BASE}/api/ciphers/c1/restore`],
        ['DELETE', `${BASE}/api/ciphers/c1`],
        ['DELETE', `${BASE}/api/folders/f1`],
      ],
    );
  });

  it('encrypts folder create/rename for both V1 (2.) and V2 (7.) user keys', async () => {
    for (const [label, key, prefix] of [
      ['v1', makeV1Key(), '2.'],
      ['v2', makeV2Key(), '7.'],
    ] as const) {
      const seenBodies: Array<{ name: string }> = [];
      const ops = createVaultOpsController({
        getSession: async () => ({ serverUrl: BASE, accessToken: TOKEN, userKey: key }),
        fetch: (async (_input, init) => {
          const parsed = JSON.parse(String(init?.body)) as { name: string };
          seenBodies.push(parsed);
          return jsonRes({ id: `fld-${label}`, name: parsed.name });
        }) as typeof fetch,
      });

      const created = await ops.createFolder(`  Work ${label}  `);
      assert.equal(created.ok, true);
      if (!created.ok) return;
      assert.equal(created.folder.name, `Work ${label}`);
      assert.ok(seenBodies[0]!.name.startsWith(prefix));
      assert.equal(await decryptFolderName(seenBodies[0]!.name, key), `Work ${label}`);

      const renamed = await ops.renameFolder(`fld-${label}`, `Renamed ${label}`);
      assert.equal(renamed.ok, true);
      assert.ok(seenBodies[1]!.name.startsWith(prefix));
      assert.equal(await decryptFolderName(seenBodies[1]!.name, key), `Renamed ${label}`);
    }
  });

  it('patches favorite & folderId while preserving unknown fields, attachments, and fido2Credentials', async () => {
    const rawCipher: Record<string, unknown> = {
      id: 'c-meta',
      type: 1,
      favorite: false,
      folderId: 'f-old',
      unknownTop: { keep: true },
      attachments: [{ id: 'att-1' }],
      login: { username: 'enc-u', password: 'enc-p', fido2Credentials: [{ credentialId: 'pk-1' }] },
    };
    let sentBody: Record<string, unknown> | null = null;
    const ops = createVaultOpsController({
      getSession: async () => ({ serverUrl: BASE, accessToken: TOKEN, userKey: makeV1Key() }),
      fetchCipher: async () => rawCipher,
      sendCipher: async (_s, _t, _id, body) => {
        sentBody = JSON.parse(body) as Record<string, unknown>;
        return { id: 'c-meta', refusal: null, status: 200 };
      },
    });

    const res = await ops.setCipherMeta('c-meta', { favorite: true, folderId: 'f-new' });
    assert.deepEqual(res, { ok: true, id: 'c-meta' });
    assert.equal(sentBody!.favorite, true);
    assert.equal(sentBody!.folderId, 'f-new');
    assert.deepEqual(sentBody!.unknownTop, { keep: true });
    assert.deepEqual(sentBody!.attachments, [{ id: 'att-1' }]);
    assert.deepEqual((sentBody!.login as Record<string, unknown>).fido2Credentials, [{ credentialId: 'pk-1' }]);
    assert.equal(rawCipher.favorite, false);
  });

  it('saves custom fields with zero hidden-value echo and matches URIs with regex disabled and equiv domains', async () => {
    const userKey = makeV1Key();
    const hiddenSecret = 'SuperHiddenFieldValue-998877!';
    let sentCipher: Record<string, unknown> | null = null;
    const rawCipher: Record<string, unknown> = {
      id: 'c-fields',
      type: 1,
      attachments: [{ id: 'a1' }],
      unknownExtra: 'keep-me',
      login: { fido2Credentials: [{ credentialId: 'cred-1' }] },
      fields: [],
    };

    const ops = createVaultOpsController({
      getSession: async () => ({ serverUrl: BASE, accessToken: TOKEN, userKey }),
      registrableDomain: testRegDomain,
      fetchCipher: async () => rawCipher,
      sendCipher: async (_s, _t, _id, body) => {
        sentCipher = JSON.parse(body) as Record<string, unknown>;
        return { id: 'c-fields', refusal: null, status: 200 };
      },
    });

    const okRes = await ops.saveCustomFields('c-fields', [
      { name: 'Team', value: 'Core', type: FIELD_TYPE_TEXT },
      { name: 'Recovery', value: hiddenSecret, type: FIELD_TYPE_HIDDEN },
    ]);
    assert.deepEqual(okRes, { ok: true, id: 'c-fields', fieldCount: 2 });
    assert.equal(JSON.stringify(okRes).includes(hiddenSecret), false);
    assert.equal(JSON.stringify(sentCipher).includes(hiddenSecret), false);
    assert.equal(sentCipher!.unknownExtra, 'keep-me');
    assert.deepEqual(sentCipher!.attachments, [{ id: 'a1' }]);

    const encFields = sentCipher!.fields as Array<{ name: string; value: string; type: number }>;
    const decHidden = await decryptCustomField(encFields[1]!, userKey);
    assert.equal(decHidden.value, hiddenSecret);

    // Invalid hidden field error must never echo the hidden value.
    const badRes = await ops.saveCustomFields('c-fields', [
      { name: '  ', value: hiddenSecret, type: FIELD_TYPE_HIDDEN },
    ]);
    assert.deepEqual(badRes, { ok: false, code: 'empty_name' });
    assert.equal(JSON.stringify(badRes).includes(hiddenSecret), false);

    // URI match: mode 4 regex disabled, equivalent domain matches in mode 0.
    const matchRes = ops.matchItemUris(
      [
        { uri: '.*example\\.test.*', match: 4 },
        { uri: 'https://beta.example.test/', match: 0 },
      ],
      'https://login.alpha.example.test/auth',
      { equivalentDomains: [['alpha.example.test', 'beta.example.test']] },
    );
    assert.equal(matchRes.matched, true);
    assert.equal(matchRes.results[0]!.matched, false);
    assert.equal(matchRes.results[0]!.reason, 'regex_disabled');
    assert.equal(matchRes.results[1]!.matched, true);
    assert.equal(matchRes.results[1]!.reason, 'equivalent_domain');
  });

  it('creates/edits shared org logins strictly with orgKey and enforces viewPassword:false', async () => {
    const personalKey = makeV1Key();
    const orgKey = makeV1Key();
    const collections: OrgCollectionAccess[] = [
      { id: 'col-w', organizationId: 'org-1', readOnly: false, hidePasswords: false },
      { id: 'col-ro', organizationId: 'org-1', readOnly: true, hidePasswords: false },
    ];
    let createdPayload: Record<string, unknown> | null = null;
    let editedPayload: Record<string, unknown> | null = null;
    const encOldPw = await encryptV1(utf8ToBytes('OrgSecretPw-1!'), orgKey.rawKey);
    const encName = await encryptV1(utf8ToBytes('Shared Portal'), orgKey.rawKey);

    const orgCipher: Record<string, unknown> = {
      id: 'org-c1',
      type: 1,
      organizationId: 'org-1',
      collectionIds: ['col-w'],
      viewPassword: false,
      edit: true,
      name: encName,
      login: { password: encOldPw, fido2Credentials: [{ credentialId: 'org-pk' }] },
      attachments: [{ id: 'org-att' }],
    };

    const ops = createVaultOpsController({
      getSession: async () => ({ serverUrl: BASE, accessToken: TOKEN, userKey: personalKey }),
      getOrgKey: async (id) => (id === 'org-1' ? orgKey : null),
      listOrgCollections: async () => collections,
      fetchCipher: async () => orgCipher,
      sendOrgCreate: async (_s, _t, payload) => {
        createdPayload = payload as unknown as Record<string, unknown>;
        return { id: 'org-new', refusal: null, status: 200 };
      },
      sendCipher: async (_s, _t, _id, body) => {
        editedPayload = JSON.parse(body) as Record<string, unknown>;
        return { id: 'org-c1', refusal: null, status: 200 };
      },
    });

    // Missing org key fails closed (never falls back to personalKey).
    assert.deepEqual(
      await ops.createOrgLogin({ organizationId: 'org-missing', collectionIds: ['col-w'], name: 'X' }),
      { ok: false, code: 'org_key_missing' },
    );

    // Read-only collection refused.
    assert.deepEqual(
      await ops.createOrgLogin({ organizationId: 'org-1', collectionIds: ['col-ro'], name: 'X' }),
      { ok: false, code: 'org_collection_read_only' },
    );

    // Create encrypts with orgKey (NOT personalKey).
    const created = await ops.createOrgLogin({
      organizationId: 'org-1',
      collectionIds: ['col-w'],
      name: 'Org Item',
      password: 'OrgPw-Create-9!',
    });
    assert.deepEqual(created, { ok: true, id: 'org-new' });
    const cCipher = createdPayload!.cipher as { name: string; login: { password: string } };
    assert.equal(await decryptV1String(cCipher.name, orgKey.rawKey), 'Org Item');
    await assert.rejects(() => decryptV1String(cCipher.name, personalKey.rawKey));

    // viewPassword:false blocks password edits with org_password_hidden.
    assert.deepEqual(await ops.editOrgLogin('org-c1', { password: 'NewSecretPassword!' }), {
      ok: false,
      code: 'org_password_hidden',
    });

    // Non-secret edit succeeds and preserves encrypted password, attachments, and fido2Credentials verbatim.
    const edited = await ops.editOrgLogin('org-c1', { name: 'Shared Portal Renamed' });
    assert.deepEqual(edited, { ok: true, id: 'org-c1' });
    assert.equal(await decryptV1String(editedPayload!.name as string, orgKey.rawKey), 'Shared Portal Renamed');
    assert.equal((editedPayload!.login as Record<string, unknown>).password, encOldPw);
    assert.deepEqual(editedPayload!.attachments, [{ id: 'org-att' }]);
    assert.deepEqual((editedPayload!.login as Record<string, unknown>).fido2Credentials, [{ credentialId: 'org-pk' }]);
  });

  it('saveCustomFields on shared org ciphers enforces org access and encrypts strictly with orgKey', async () => {
    const personalKey = makeV1Key();
    const orgKey = makeV1Key();
    const hiddenSecret = 'OrgHiddenCustomField-42!';
    const collections: OrgCollectionAccess[] = [
      { id: 'col-w', organizationId: 'org-1', readOnly: false, hidePasswords: false },
      { id: 'col-ro', organizationId: 'org-1', readOnly: true, hidePasswords: false },
      { id: 'col-hp', organizationId: 'org-1', readOnly: false, hidePasswords: true },
    ];
    let currentCipher: Record<string, unknown> = {
      id: 'org-f1',
      type: 1,
      organizationId: 'org-1',
      collectionIds: ['col-w'],
      viewPassword: true,
      edit: true,
      fields: [],
    };
    let sentBody: Record<string, unknown> | null = null;
    let sendCount = 0;

    const ops = createVaultOpsController({
      getSession: async () => ({ serverUrl: BASE, accessToken: TOKEN, userKey: personalKey }),
      getOrgKey: async (id) => (id === 'org-1' ? orgKey : null),
      listOrgCollections: async () => collections,
      fetchCipher: async () => currentCipher,
      sendCipher: async (_s, _t, _id, body) => {
        sendCount++;
        sentBody = JSON.parse(body) as Record<string, unknown>;
        return { id: 'org-f1', refusal: null, status: 200 };
      },
    });

    // Missing orgKey fails closed (never falls back to personalKey).
    currentCipher = { ...currentCipher, organizationId: 'org-missing' };
    assert.deepEqual(
      await ops.saveCustomFields('org-f1', [{ name: 'Note', value: 'v', type: FIELD_TYPE_TEXT }]),
      { ok: false, code: 'org_key_missing' },
    );
    assert.equal(sendCount, 0);

    // Read-only collection refused.
    currentCipher = { ...currentCipher, organizationId: 'org-1', collectionIds: ['col-ro'] };
    assert.deepEqual(
      await ops.saveCustomFields('org-f1', [{ name: 'Note', value: 'v', type: FIELD_TYPE_TEXT }]),
      { ok: false, code: 'org_cipher_read_only' },
    );
    assert.equal(sendCount, 0);

    // edit:false refused.
    currentCipher = { ...currentCipher, collectionIds: ['col-w'], edit: false };
    assert.deepEqual(
      await ops.saveCustomFields('org-f1', [{ name: 'Note', value: 'v', type: FIELD_TYPE_TEXT }]),
      { ok: false, code: 'org_cipher_read_only' },
    );
    assert.equal(sendCount, 0);

    // hidePasswords:true collection refused.
    currentCipher = { ...currentCipher, collectionIds: ['col-hp'], edit: true, viewPassword: true };
    assert.deepEqual(
      await ops.saveCustomFields('org-f1', [{ name: 'Secret', value: hiddenSecret, type: FIELD_TYPE_HIDDEN }]),
      { ok: false, code: 'org_password_hidden' },
    );
    assert.equal(sendCount, 0);

    // viewPassword:false refused.
    currentCipher = { ...currentCipher, collectionIds: ['col-w'], edit: true, viewPassword: false };
    assert.deepEqual(
      await ops.saveCustomFields('org-f1', [{ name: 'Note', value: 'v', type: FIELD_TYPE_TEXT }]),
      { ok: false, code: 'org_password_hidden' },
    );
    assert.equal(sendCount, 0);

    // Writable org cipher encrypts strictly with orgKey (decrypts with orgKey, fails with personalKey).
    currentCipher = { ...currentCipher, collectionIds: ['col-w'], edit: true, viewPassword: true };
    const okRes = await ops.saveCustomFields('org-f1', [
      { name: 'Recovery', value: hiddenSecret, type: FIELD_TYPE_HIDDEN },
    ]);
    assert.deepEqual(okRes, { ok: true, id: 'org-f1', fieldCount: 1 });
    assert.equal(sendCount, 1);
    const encFields = sentBody!.fields as Array<{ name: string; value: string; type: number }>;
    assert.equal((await decryptCustomField(encFields[0]!, orgKey)).value, hiddenSecret);
    await assert.rejects(() => decryptCustomField(encFields[0]!, personalKey));
  });

  it('defaultSendOrgCreate sends credentials: omit alongside redirect: manual and cache: no-store', async () => {
    const orgKey = makeV1Key();
    let seenInit: RequestInit | undefined;
    const ops = createVaultOpsController({
      getSession: async () => ({ serverUrl: BASE, accessToken: TOKEN, userKey: makeV1Key() }),
      getOrgKey: async () => orgKey,
      listOrgCollections: async () => [
        { id: 'col-w', organizationId: 'org-1', readOnly: false, hidePasswords: false },
      ],
      fetch: (async (_input, init) => {
        seenInit = init;
        return jsonRes({ id: 'org-created-1' });
      }) as typeof fetch,
    });

    const res = await ops.createOrgLogin({
      organizationId: 'org-1',
      collectionIds: ['col-w'],
      name: 'Shared',
    });
    assert.deepEqual(res, { ok: true, id: 'org-created-1' });
    assert.equal(seenInit?.credentials, 'omit');
    assert.equal(seenInit?.redirect, 'manual');
    assert.equal(seenInit?.cache, 'no-store');
  });
});
