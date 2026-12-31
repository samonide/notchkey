import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildMergePreview,
  classifyLoginAuthKind,
  filterActiveItems,
  findDuplicateLogins,
  isItemArchived,
  type HygieneLoginCipher,
} from '../src/core/hygiene.js';

describe('vault hygiene duplicate finder & non-destructive merge preview', () => {
  it('groups exact vs same-account duplicates without leaking plaintext passwords', () => {
    const items: HygieneLoginCipher[] = [
      {
        id: 'e1',
        username: 'Mira@Example.test',
        password: 'ExactSecretPassword!1',
        uris: [{ uri: 'https://alpha.example.test/login' }],
      },
      {
        id: 'e2',
        username: 'mira@example.test',
        password: 'ExactSecretPassword!1',
        uris: [{ uri: 'https://alpha.example.test/settings' }],
      },
      {
        id: 's1',
        username: 'alex@example.test',
        password: 'OldPassword!22',
        uris: [{ uri: 'https://beta.example.test/' }],
      },
      {
        id: 's2',
        username: 'alex@example.test',
        password: 'NewPassword!33',
        uris: [{ uri: 'https://beta.example.test/signin' }],
      },
      {
        id: 'arch',
        username: 'mira@example.test',
        password: 'ExactSecretPassword!1',
        uris: [{ uri: 'https://alpha.example.test/' }],
        archivedDate: '2026-01-01T00:00:00.000Z',
      },
      {
        id: 'uniq',
        username: 'solo@example.test',
        password: 'UniquePassword!44',
        uris: [{ uri: 'https://gamma.example.test/' }],
      },
    ];

    const groups = findDuplicateLogins(items);
    assert.equal(groups.length, 2);
    assert.equal(groups[0]!.kind, 'exact');
    assert.equal(groups[0]!.host, 'alpha.example.test');
    assert.deepEqual(groups[0]!.itemIds, ['e1', 'e2']);
    assert.equal(groups[1]!.kind, 'same-account');
    assert.equal(groups[1]!.host, 'beta.example.test');
    assert.deepEqual(groups[1]!.itemIds, ['s1', 's2']);

    const json = JSON.stringify(groups);
    assert.doesNotMatch(json, /ExactSecretPassword|OldPassword|NewPassword/);
  });

  it('merges URIs, TOTP, custom fields, fido2Credentials, attachments, and unknown fields without mutating inputs or polluting prototypes', () => {
    const pollutedDup = JSON.parse(
      '{"id":"d2","username":"mira@example.test","password":"DupPassword!2","totp":"JBSWY3DPEHPK3PXP","notes":"dup note","uris":[{"uri":"https://app.example.test/"},{"uri":"https://alt.example.test/"}],"fields":[{"name":"pin","value":"9999","type":1},{"name":"role","value":"admin","type":0}],"fido2Credentials":[{"credentialId":"pk-2","rpId":"app.example.test"}],"attachments":[{"id":"att-2","fileName":"keys.txt"}],"vendorMeta":{"keep":true},"__proto__":{"polluted":true},"constructor":{"bad":1}}',
    ) as HygieneLoginCipher;

    const primary: HygieneLoginCipher = {
      id: 'd1',
      name: 'App',
      username: 'mira@example.test',
      password: 'PrimaryPassword!1',
      totp: null,
      notes: 'primary note',
      uris: [{ uri: 'https://APP.example.test/' }],
      fields: [{ name: 'pin', value: '1234', type: 1 }],
      fido2Credentials: [{ credentialId: 'pk-1', rpId: 'app.example.test' }],
      attachments: [{ id: 'att-1', fileName: 'recovery.txt' }],
      primaryExtra: 42,
    };
    const primarySnap = JSON.stringify(primary);
    const dupSnap = JSON.stringify(pollutedDup);

    const preview = buildMergePreview(primary, [pollutedDup]);

    // Inputs untouched.
    assert.equal(JSON.stringify(primary), primarySnap);
    assert.equal(JSON.stringify(pollutedDup), dupSnap);

    // No prototype pollution.
    assert.equal(({} as Record<string, unknown>).polluted, undefined);
    assert.equal(Object.prototype.hasOwnProperty.call(preview.merged, '__proto__'), false);
    assert.equal(Object.prototype.hasOwnProperty.call(preview.merged, 'constructor'), false);

    // Preserved & merged fields.
    assert.deepEqual(preview.droppedDuplicateIds, ['d2']);
    assert.equal(preview.merged.uris?.length, 2);
    assert.equal(preview.merged.totp, 'JBSWY3DPEHPK3PXP');
    assert.equal(preview.merged.password, 'PrimaryPassword!1');
    assert.equal(preview.merged.notes, 'primary note\n---\ndup note');
    assert.equal(preview.merged.fields?.length, 2);
    assert.equal(preview.merged.fido2Credentials?.length, 2);
    assert.equal(preview.merged.attachments?.length, 2);
    assert.equal(preview.merged.primaryExtra, 42);
    assert.deepEqual(preview.merged.vendorMeta, { keep: true });
    assert.deepEqual(preview.unknownFieldsPreserved, ['primaryExtra', 'vendorMeta']);

    // Conflicts reported without leaking secret values.
    assert.deepEqual(preview.conflicts, [
      { field: 'password', itemIds: ['d1', 'd2'] },
      { field: 'notes', itemIds: ['d1', 'd2'] },
      { field: 'customField', name: 'pin', itemIds: ['d1', 'd2'] },
    ]);
    assert.doesNotMatch(JSON.stringify(preview.conflicts), /PrimaryPassword|DupPassword|1234|9999/);
  });
});

describe('vault hygiene archive exclusion & SSO/passkey detection', () => {
  it('excludes server archivedDate, local archived IDs, and deletedDate items', () => {
    const items: HygieneLoginCipher[] = [
      { id: 'keep', archivedDate: null, deletedDate: null },
      { id: 'srv-arch', archivedDate: '2026-06-01T00:00:00.000Z' },
      { id: 'loc-arch' },
      { id: 'del', deletedDate: '2026-07-01T00:00:00.000Z' },
    ];
    const localArchived = new Set(['loc-arch']);
    assert.equal(isItemArchived(items[0]!, localArchived), false);
    assert.equal(isItemArchived(items[1]!, localArchived), true);
    assert.equal(isItemArchived(items[2]!, localArchived), true);
    assert.deepEqual(
      filterActiveItems(items, localArchived).map((i) => i.id),
      ['keep'],
    );
  });

  it('classifies password, passkey, Google/Apple/GitHub/Microsoft SSO, and empty logins', () => {
    assert.equal(classifyLoginAuthKind({ id: '1', password: 'pw!' }), 'password');
    assert.equal(
      classifyLoginAuthKind({ id: '2', password: '', fido2Credentials: [{ credentialId: 'c1' }] }),
      'passkey',
    );
    assert.equal(
      classifyLoginAuthKind({ id: '3', name: 'Docs (Sign in with Google)', password: '' }),
      'sso',
    );
    assert.equal(
      classifyLoginAuthKind({ id: '4', notes: 'Uses Apple SSO', password: null }),
      'sso',
    );
    assert.equal(
      classifyLoginAuthKind({
        id: '5',
        password: '',
        fields: [{ name: 'sso', value: 'github', type: 0 }],
      }),
      'sso',
    );
    assert.equal(
      classifyLoginAuthKind({ id: '6', notes: 'Continue with Microsoft', password: '' }),
      'sso',
    );
    assert.equal(classifyLoginAuthKind({ id: '7', name: 'Empty Entry', password: '' }), 'empty');
  });
});
