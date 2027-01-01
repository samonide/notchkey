import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { bytesToUtf8, randomBytes, utf8ToBytes } from '../src/crypto/bytes.js';
import { decryptV1, encryptV1 } from '../src/crypto/enc-v1.js';
import {
  buildOrgCreateCipherPayload,
  buildOrgEditCipherPayload,
  getEffectiveCipherAccess,
  isWritableCollection,
  OrgSaveError,
  type OrgCipherItem,
  type OrgCollectionAccess,
} from '../src/crypto/org-save.js';
import type { UnwrappedUserKey } from '../src/crypto/vault.js';

const ORG_ID = 'org-acme-001';
const DEMO_SECRET = 'OrgDemoSecret-9988!';
const DEMO_NEW_SECRET = 'OrgNewSecret-4455!';
const DEMO_TOTP = 'JBSWY3DPEHPK3PXP';

function makeKey(): UnwrappedUserKey {
  return { version: 1, rawKey: randomBytes(64) };
}

async function decText(enc: unknown, key: UnwrappedUserKey): Promise<string> {
  assert.equal(typeof enc, 'string');
  return bytesToUtf8(await decryptV1(enc as string, key.rawKey));
}

describe('org-save permission helpers', () => {
  it('evaluates writable collections and fails closed for readOnly / missing / edit:false / hidePasswords', () => {
    const rw: OrgCollectionAccess = { id: 'col-rw', organizationId: ORG_ID, readOnly: false, hidePasswords: false };
    const ro: OrgCollectionAccess = { id: 'col-ro', organizationId: ORG_ID, readOnly: true, hidePasswords: false };
    const hp: OrgCollectionAccess = { id: 'col-hp', organizationId: ORG_ID, readOnly: false, hidePasswords: true };
    const otherOrg: OrgCollectionAccess = { id: 'col-other', organizationId: 'org-other', readOnly: false, hidePasswords: false };

    assert.equal(isWritableCollection(rw), true);
    assert.equal(isWritableCollection(ro), false);
    assert.equal(isWritableCollection({ id: '', readOnly: false }), false);

    const base: OrgCipherItem = {
      id: 'c1',
      type: 1,
      organizationId: ORG_ID,
      collectionIds: ['col-rw'],
      edit: true,
      viewPassword: true,
      login: {},
    };
    assert.deepEqual(getEffectiveCipherAccess(base, [rw, ro, hp, otherOrg]), {
      editable: true,
      hidePasswords: false,
      writableCollectionIds: ['col-rw'],
    });

    // readOnly collection only -> not editable
    assert.deepEqual(
      getEffectiveCipherAccess({ ...base, collectionIds: ['col-ro'] }, [rw, ro]),
      { editable: false, hidePasswords: false, writableCollectionIds: [] },
    );

    // Other org's collection never grants write access
    assert.deepEqual(
      getEffectiveCipherAccess({ ...base, collectionIds: ['col-other'] }, [rw, otherOrg]),
      { editable: false, hidePasswords: false, writableCollectionIds: [] },
    );

    // cipher.edit === false overrides writable collection
    assert.equal(getEffectiveCipherAccess({ ...base, edit: false }, [rw]).editable, false);

    // viewPassword === false hides passwords
    assert.equal(getEffectiveCipherAccess({ ...base, viewPassword: false }, [rw]).hidePasswords, true);

    // collection hidePasswords === true hides passwords even when cipher.viewPassword === true
    assert.deepEqual(
      getEffectiveCipherAccess({ ...base, collectionIds: ['col-rw', 'col-hp'] }, [rw, hp]),
      { editable: true, hidePasswords: true, writableCollectionIds: ['col-rw', 'col-hp'] },
    );

    // missing organizationId fails closed
    assert.deepEqual(
      getEffectiveCipherAccess({ ...base, organizationId: null }, [rw]),
      { editable: false, hidePasswords: true, writableCollectionIds: [] },
    );
  });
});

describe('buildOrgCreateCipherPayload', () => {
  it('encrypts all fields with the organization key (personal userKey cannot decrypt)', async () => {
    const orgKey = makeKey();
    const personalKey = makeKey();
    const collections: OrgCollectionAccess[] = [
      { id: 'col-rw', organizationId: ORG_ID, readOnly: false },
    ];

    const payload = await buildOrgCreateCipherPayload({
      draft: {
        organizationId: ORG_ID,
        collectionIds: ['col-rw', 'col-rw'],
        name: 'Shared App',
        username: 'team@example.test',
        password: DEMO_SECRET,
        totp: DEMO_TOTP,
        notes: 'Runbook link inside',
        uris: [{ uri: 'https://app.example.test/login', match: 0 }],
        favorite: true,
        reprompt: 1,
      },
      orgKey,
      collections,
    });

    assert.equal(payload.cipher.type, 1);
    assert.equal(payload.cipher.organizationId, ORG_ID);
    assert.deepEqual(payload.collectionIds, ['col-rw']);
    assert.equal(payload.cipher.favorite, true);
    assert.equal(payload.cipher.reprompt, 1);

    const login = payload.cipher.login as {
      username: string;
      password: string;
      totp: string;
      uris: Array<{ uri: string; match: number | null }>;
    };

    // Decrypting with orgKey succeeds.
    assert.equal(await decText(payload.cipher.name, orgKey), 'Shared App');
    assert.equal(await decText(payload.cipher.notes, orgKey), 'Runbook link inside');
    assert.equal(await decText(login.username, orgKey), 'team@example.test');
    assert.equal(await decText(login.password, orgKey), DEMO_SECRET);
    assert.equal(await decText(login.totp, orgKey), DEMO_TOTP);
    assert.equal(await decText(login.uris[0]!.uri, orgKey), 'https://app.example.test/login');
    assert.equal(login.uris[0]!.match, 0);

    // Decrypting with personal userKey MUST fail.
    await assert.rejects(() => decryptV1(login.password, personalKey.rawKey));
    await assert.rejects(() => decryptV1(payload.cipher.name as string, personalKey.rawKey));
  });

  it('refuses missing orgId, empty/readOnly collections, invalid orgKey, and never echoes secrets', async () => {
    const orgKey = makeKey();
    const collections: OrgCollectionAccess[] = [
      { id: 'col-ro', organizationId: ORG_ID, readOnly: true },
    ];

    await assert.rejects(
      () =>
        buildOrgCreateCipherPayload({
          draft: { organizationId: '', collectionIds: ['col-ro'], name: 'X', password: DEMO_SECRET },
          orgKey,
          collections,
        }),
      (err: unknown) => err instanceof OrgSaveError && err.code === 'org_id_required' && !err.message.includes(DEMO_SECRET),
    );

    await assert.rejects(
      () =>
        buildOrgCreateCipherPayload({
          draft: { organizationId: ORG_ID, collectionIds: [], name: 'X', password: DEMO_SECRET },
          orgKey,
          collections,
        }),
      (err: unknown) => err instanceof OrgSaveError && err.code === 'org_collection_required' && !err.message.includes(DEMO_SECRET),
    );

    await assert.rejects(
      () =>
        buildOrgCreateCipherPayload({
          draft: { organizationId: ORG_ID, collectionIds: ['col-ro'], name: 'X', password: DEMO_SECRET },
          orgKey,
          collections,
        }),
      (err: unknown) => err instanceof OrgSaveError && err.code === 'org_collection_read_only' && !err.message.includes(DEMO_SECRET),
    );

    await assert.rejects(
      () =>
        buildOrgCreateCipherPayload({
          draft: { organizationId: ORG_ID, collectionIds: ['col-ro'], name: 'X', password: DEMO_SECRET },
          orgKey: { version: 2, rawKey: randomBytes(64) },
          collections: [{ id: 'col-ro', organizationId: ORG_ID, readOnly: false }],
        }),
      (err: unknown) => err instanceof OrgSaveError && err.code === 'org_key_invalid',
    );
  });
});

describe('buildOrgEditCipherPayload', () => {
  async function makeOrgCipher(orgKey: UnwrappedUserKey, overrides: Partial<OrgCipherItem> = {}) {
    const encName = await encryptV1(utf8ToBytes('Original App'), orgKey.rawKey);
    const encUser = await encryptV1(utf8ToBytes('orig@example.test'), orgKey.rawKey);
    const encPass = await encryptV1(utf8ToBytes(DEMO_SECRET), orgKey.rawKey);
    const encTotp = await encryptV1(utf8ToBytes(DEMO_TOTP), orgKey.rawKey);
    const encNotes = await encryptV1(utf8ToBytes('Old notes'), orgKey.rawKey);
    const encUri = await encryptV1(utf8ToBytes('https://orig.example.test/'), orgKey.rawKey);

    const cipher: OrgCipherItem = {
      id: 'cipher-org-1',
      type: 1,
      organizationId: ORG_ID,
      collectionIds: ['col-rw'],
      revisionDate: '2026-12-01T00:00:00Z',
      edit: true,
      viewPassword: true,
      name: encName,
      notes: encNotes,
      attachments: [{ id: 'att-1', fileName: 'enc-name', size: '128' }],
      customUnknownTop: { nested: 'keep-me' },
      login: {
        username: encUser,
        password: encPass,
        totp: encTotp,
        uris: [{ uri: encUri, match: 1 }],
        fido2Credentials: [{ credentialId: 'pk-1' }],
      },
      ...overrides,
    };
    return { cipher, encPass, encTotp };
  }

  it('refuses edits on read-only ciphers and enforces viewPassword:false / hidePasswords:true while allowing metadata edits', async () => {
    const orgKey = makeKey();
    const { cipher, encPass, encTotp } = await makeOrgCipher(orgKey, { viewPassword: false });
    const rw: OrgCollectionAccess = { id: 'col-rw', organizationId: ORG_ID, readOnly: false, hidePasswords: false };
    const ro: OrgCollectionAccess = { id: 'col-ro', organizationId: ORG_ID, readOnly: true, hidePasswords: false };
    const hp: OrgCollectionAccess = { id: 'col-hp', organizationId: ORG_ID, readOnly: false, hidePasswords: true };

    // Read-only collection refuses edit
    await assert.rejects(
      () =>
        buildOrgEditCipherPayload({
          cipher: { ...cipher, collectionIds: ['col-ro'] },
          changes: { name: 'Rename' },
          orgKey,
          collections: [ro],
        }),
      (err: unknown) => err instanceof OrgSaveError && err.code === 'org_cipher_read_only',
    );

    // viewPassword:false refuses password edit without echoing secret
    await assert.rejects(
      () =>
        buildOrgEditCipherPayload({
          cipher,
          changes: { password: DEMO_NEW_SECRET },
          orgKey,
          collections: [rw],
        }),
      (err: unknown) => err instanceof OrgSaveError && err.code === 'org_password_hidden' && !err.message.includes(DEMO_NEW_SECRET),
    );

    // viewPassword:false refuses totp edit
    await assert.rejects(
      () =>
        buildOrgEditCipherPayload({
          cipher,
          changes: { totp: 'NEWSECRET' },
          orgKey,
          collections: [rw],
        }),
      (err: unknown) => err instanceof OrgSaveError && err.code === 'org_password_hidden' && !err.message.includes('NEWSECRET'),
    );

    // Collection hidePasswords:true also refuses password edit even if cipher.viewPassword === true
    await assert.rejects(
      () =>
        buildOrgEditCipherPayload({
          cipher: { ...cipher, viewPassword: true, collectionIds: ['col-hp'] },
          changes: { password: DEMO_NEW_SECRET },
          orgKey,
          collections: [hp],
        }),
      (err: unknown) => err instanceof OrgSaveError && err.code === 'org_password_hidden',
    );

    // Safe non-secret edit succeeds and preserves encrypted password & totp verbatim!
    const updated = await buildOrgEditCipherPayload({
      cipher,
      changes: {
        name: 'Updated App',
        notes: 'New notes',
        uris: [{ uri: 'https://updated.example.test/', match: 0 }],
      },
      orgKey,
      collections: [rw],
    });
    const login = updated.login as {
      password: string;
      totp: string;
      uris: Array<{ uri: string; match: number | null }>;
      fido2Credentials: unknown[];
    };
    assert.equal(await decText(updated.name, orgKey), 'Updated App');
    assert.equal(await decText(updated.notes, orgKey), 'New notes');
    assert.equal(await decText(login.uris[0]!.uri, orgKey), 'https://updated.example.test/');
    assert.equal(login.password, encPass, 'password ciphertext must remain byte-for-byte identical');
    assert.equal(login.totp, encTotp, 'totp ciphertext must remain byte-for-byte identical');
  });

  it('encrypts updated password with orgKey (not personalKey), preserves unknown fields/attachments/passkeys, strips __proto__, and does not mutate input', async () => {
    const orgKey = makeKey();
    const personalKey = makeKey();
    const { cipher } = await makeOrgCipher(orgKey);
    const polluted = JSON.parse(
      JSON.stringify(cipher).replace(
        '"customUnknownTop":{"nested":"keep-me"}',
        '"customUnknownTop":{"nested":"keep-me","__proto__":{"polluted":true}},"__proto__":{"evil":true}',
      ),
    ) as OrgCipherItem;
    const beforeSnapshot = JSON.stringify(polluted);

    const updated = await buildOrgEditCipherPayload({
      cipher: polluted,
      changes: { password: DEMO_NEW_SECRET },
      orgKey,
      collections: [{ id: 'col-rw', organizationId: ORG_ID, readOnly: false }],
    });

    assert.equal(JSON.stringify(polluted), beforeSnapshot, 'input cipher must not be mutated');
    assert.equal(({} as Record<string, unknown>).polluted, undefined);
    assert.equal(({} as Record<string, unknown>).evil, undefined);
    assert.equal(Object.prototype.hasOwnProperty.call(updated, '__proto__'), false);
    assert.deepEqual(updated.customUnknownTop, { nested: 'keep-me' });
    assert.deepEqual(updated.attachments, [{ id: 'att-1', fileName: 'enc-name', size: '128' }]);
    assert.deepEqual((updated.login as { fido2Credentials: unknown[] }).fido2Credentials, [{ credentialId: 'pk-1' }]);
    assert.deepEqual(updated.collectionIds, ['col-rw']);

    const newEncPass = (updated.login as { password: string }).password;
    assert.equal(await decText(newEncPass, orgKey), DEMO_NEW_SECRET);
    await assert.rejects(() => decryptV1(newEncPass, personalKey.rawKey));
  });
});
