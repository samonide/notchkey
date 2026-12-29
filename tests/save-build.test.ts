import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { concatBytes, randomBytes, toArrayBuffer } from '../src/crypto/bytes.js';
import { cborDecode, cborEncode, openV2Item, sealV2Item, type CborValue } from '../src/crypto/cose.js';
import { encryptV1 } from '../src/crypto/enc-v1.js';
import { buildCreate, buildEdit, isStored, readFormValues, SaveRefusedError, type LoginChanges } from '../src/crypto/save.js';
import {
  accountOf,
  asStored,
  checksum,
  encWith,
  HIDDEN,
  itemKeyOf,
  type Json,
  makeItem,
  NOTES,
  readItem,
  USER_ID,
  type Version,
} from './save-server.js';

const NOW = new Date('2026-12-29T12:00:00.500Z');
const edit = (v: Version, item: Json, changes: LoginChanges) => buildEdit(asStored(item), changes, accountOf(v), NOW);
const refusal = async (work: Promise<unknown>) => {
  const err = await work.then(() => null, (e: unknown) => e);
  assert.ok(err instanceof SaveRefusedError, `expected a refusal, got ${String(err)}`);
  return err;
};
const reasonOf = async (work: Promise<unknown>) => (await refusal(work)).reason;
const URIS = [' https://a.example.test/x ', 'https://b.example.test'];
const KINDS: Array<[string, Version, boolean]> = [['V1 with its own key', 1, true], ['V1 without a key', 1, false], ['V2', 2, true]];

for (const [label, v, keyed] of KINDS) {
  describe(`save: building an edit, ${label}`, () => {
    it('sends back every part the server would erase, and only the name differs', async () => {
      const item = await makeItem(v, { keyed });
      const body = await edit(v, item, { name: 'New name' });
      const { folderId, favorite, reprompt, archivedDate, key, revisionDate } = item;
      assert.deepEqual(
        [body.folderId, body.favorite, body.reprompt, body.archivedDate, body.key, body.lastKnownRevisionDate],
        [folderId, favorite, reprompt, archivedDate, key, revisionDate],
      );
      assert.equal(body.encryptedFor, USER_ID);
      assert.equal(typeof body.encryptedByKeyId, v === 2 ? 'string' : 'undefined');
      assert.ok(!('attachments' in body) && !('attachments2' in body));
      assert.deepEqual(await readItem(body), { ...(await readItem(item)), name: 'New name' });
      if (v === 1) {
        const { name: _a, ...sent } = body;
        for (const part of ['notes', 'login', 'fields', 'passwordHistory']) assert.deepEqual(sent[part], item[part], `${part} byte for byte`);
      }
    });

    it('moves the old password into the history, keeps five, and dates the new one', async () => {
      const item = await makeItem(v, { keyed });
      const before = await readItem(item);
      const after = await readItem(await edit(v, item, { password: ' new one ' }));
      assert.equal(after.login.password, ' new one ');
      assert.equal(after.login.passwordRevisionDate, NOW.toISOString());
      assert.deepEqual(after.passwordHistory.map((h: Json) => h.password), [' old password ', 'older 1', 'older 2', 'older 3', 'older 4']);
      assert.equal(after.passwordHistory[0].lastUsedDate, NOW.toISOString());
      assert.deepEqual(after.login.fido2Credentials, before.login.fido2Credentials);
      assert.deepEqual([after.name, after.notes, after.fields], [before.name, NOTES, before.fields]);
      assert.equal(after.fields[0].value, HIDDEN);
    });

    it('changes, adds, removes and reorders addresses and keeps the match setting', async () => {
      const item = await makeItem(v, { keyed });
      const [a, b] = URIS as [string, string];
      const body = await edit(v, item, { uris: [{ was: b, uri: b }, { was: a, uri: 'https://a2.example.test' }, { was: null, uri: 'https://c.example.test/ü' }] });
      const { login } = await readItem(body);
      assert.deepEqual(login.uris.map((u: Json) => [u.uri, u.match]), [[b, 1], ['https://a2.example.test', null], ['https://c.example.test/ü', null]]);
      if (v === 1) {
        for (const u of login.uris) assert.equal(u.uriChecksum, await checksum(u.uri));
        const sent = (body.login as Json).uris;
        assert.deepEqual(sent[0], item.login.uris[1], 'an untouched address stays byte for byte');
      }
    });

    it('lets the copy of the first address follow: reordered, first removed, none left', async () => {
      if (v === 2) return;
      const item = await makeItem(v, { keyed });
      const [a, b] = URIS as [string, string];
      const lists = [[{ was: b, uri: b }, { was: a, uri: a }], [{ was: b, uri: b }], []];
      for (const uris of lists) {
        const login = (await edit(v, item, { uris })).login as Json;
        assert.equal(login.uri, login.uris[0]?.uri ?? null);
      }
    });

    it('clears values only when asked to', async () => {
      const item = await makeItem(v, { keyed });
      const after = await readItem(await edit(v, item, { username: '', password: '', totp: '', notes: '', uris: [] }));
      assert.deepEqual([after.login.username, after.login.password, after.login.totp, after.notes, after.login.uris], [null, null, null, null, []]);
      assert.equal(after.passwordHistory[0].password, ' old password ');
      assert.equal(await reasonOf(edit(v, item, { name: '' })), 'no_name');
    });

    it('sends nothing when nothing was really changed', async () => {
      const item = await makeItem(v, { keyed });
      const same = { name: ' Made up ', username: 'alice ', password: ' old password ', notes: NOTES, uris: URIS.map((uri) => ({ was: uri, uri })) };
      assert.equal(await reasonOf(edit(v, item, {})), 'nothing_changed');
      assert.equal(await reasonOf(edit(v, item, same)), 'nothing_changed');
      const { hasPassword, hasTotp, ...values } = await readFormValues(asStored(item), accountOf(v));
      assert.deepEqual(values, { name: ' Made up ', username: 'alice ', notes: NOTES, uris: URIS, reprompt: false, attachments: 1, passkeys: 1, fields: 1 });
      assert.ok(hasPassword && hasTotp);
    });

    it('refuses what may not or can not be edited', async () => {
      const cases: Array<[string, (i: Json) => void]> = [
        ['not_login', (i) => (i.type = 2)],
        ['shared', (i) => (i.organizationId = '')],
        ['deleted', (i) => (i.deletedDate = '2026-01-01T00:00:00Z')],
        ['not_allowed', (i) => (i.edit = false)],
        ['not_allowed', (i) => (i.viewPassword = false)],
        ['protection', (i) => (i.reprompt = 7)],
      ];
      for (const [reason, patch] of cases) {
        assert.equal(await reasonOf(edit(v, await makeItem(v, { keyed, patch }), { name: 'x' })), reason);
      }
      const other = await encryptV1(randomBytes(64), randomBytes(64));
      assert.equal(await reasonOf(edit(v, await makeItem(v, { keyed, patch: (i) => (i.key = other) }), { name: 'x' })), 'unreadable');
      const gone = edit(v, await makeItem(v, { keyed }), { uris: [{ was: 'https://gone.example.test', uri: 'x' }] });
      assert.equal(await reasonOf(gone), 'addresses_changed');
    });

    it('knows its own request when the server gives it back, and nothing else', async () => {
      const item = await makeItem(v, { keyed });
      const body = await edit(v, item, { password: 'new' });
      const back = { ...item, ...JSON.parse(JSON.stringify(body)) };
      assert.ok(isStored(body, asStored(back)));
      for (const patch of [{ folderId: null }, { reprompt: 1 }, { archivedDate: null }, { key: item.key + 'A' }, { deletedDate: '2026-01-01T00:00:00Z' }, { organizationId: 'o' }]) {
        assert.ok(!isStored(body, asStored({ ...back, ...patch })), JSON.stringify(patch));
      }
      assert.ok(!isStored(body, asStored(item)));
    });
  });
}

describe('save: addresses with a bad checksum', () => {
  it('a changed address gets the checksum of exactly what was typed, spaces too', async () => {
    const item = await makeItem(1);
    const [, b] = (await readItem(item)).login.uris;
    const typed = '  https://b.example.test/new ';
    const body = await buildEdit(asStored(item), { uris: [{ was: ' https://a.example.test/x ', uri: ' https://a.example.test/x ' }, { was: b.uri, uri: typed }] }, accountOf(1), new Date());
    const { uris } = (await readItem(body as Json)).login;
    assert.deepEqual(uris[1], { uri: typed, uriChecksum: await checksum(typed), match: 1 });
  });

  it('refuses and names the address, and never writes a new checksum for it', async () => {
    for (const bad of ['wrong', 'missing'] as const) {
      const item = await makeItem(1);
      const enc = encWith(await itemKeyOf(item));
      item.login.uris[1].uriChecksum = bad === 'missing' ? null : await enc(await checksum('https://other.example.test'));
      const err = await refusal(edit(1, item, { name: 'x' }));
      assert.deepEqual([err.reason, err.addresses], ['bad_address', [URIS[1]]]);
    }
  });
  it('allows a missing one only on a login without its own key, and keeps it so', async () => {
    const item = await makeItem(1, { keyed: false });
    delete item.login.uris[1].uriChecksum;
    const body = await edit(1, item, { name: 'x' });
    assert.deepEqual(body.login, item.login);
  });
});

describe('save: parts we do not know', () => {
  it('refuses extra parts next to or around the sealed content', async () => {
    const item = await makeItem(2);
    const box = JSON.parse(item.data);
    for (const data of [{ ...box, extra: 1 }, { ...box, format_version: 2 }, { format_version: 1, wrapped_cek: box.wrapped_cek }]) {
      assert.equal(await reasonOf(edit(2, { ...item, data: JSON.stringify(data) }, { name: 'x' })), 'unknown_parts');
    }
    assert.equal(await reasonOf(edit(2, { ...item, name: '2.a|b|c' }, { name: 'x' })), 'unknown_parts');
    assert.equal(await reasonOf(edit(2, { ...item, key: null }, { name: 'x' })), 'unknown_parts');
  });

  it('refuses unknown headers and an unknown outer part, but still reads them', async () => {
    const seal = async (header: Array<[CborValue, CborValue]>, more: Array<[CborValue, CborValue]>) => {
      const [kid, k] = [randomBytes(16), randomBytes(32)];
      const pad = (b: Uint8Array, min: number) => concatBytes(b, new Uint8Array(Math.max(min - b.length, 1)).fill(Math.max(min - b.length, 1)));
      const cek = pad(cborEncode(new Map<CborValue, CborValue>([[1, 4], [2, kid], [3, 3], [4, [4]], [-1, k]])), 65);
      const head = cborEncode(new Map<CborValue, CborValue>([[1, 3], [3, 'application/x.bitwarden.cbor-padded'], [4, kid], [-80002, 2], [-80001, 1], ...header]));
      const plain = pad(cborEncode(new Map<CborValue, CborValue>([['version', '1'], ['content', new Map([['name', 'n']])], ...more])), 64);
      const iv = randomBytes(12);
      const key = await crypto.subtle.importKey('raw', toArrayBuffer(k), 'AES-GCM', false, ['encrypt']);
      const additionalData = toArrayBuffer(cborEncode(['Encrypt0', head, new Uint8Array()]));
      const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: toArrayBuffer(iv), additionalData }, key, toArrayBuffer(plain)));
      return { bytes: cborEncode([head, new Map<CborValue, CborValue>([[5, iv]]), ct]), cek };
    };
    const good = await seal([], []);
    assert.equal((await openV2Item(good.bytes, good.cek, true)).get('name'), 'n');
    for (const { bytes, cek } of [await seal([[-80009, 1]], []), await seal([], [['later', 1]])]) {
      assert.equal((await openV2Item(bytes, cek)).get('name'), 'n');
      await assert.rejects(openV2Item(bytes, cek, true));
    }
  });

  it('writes sealed content back byte for byte, unknown parts in their old order', async () => {
    let content!: Map<CborValue, CborValue>;
    await makeItem(2, { content: (c) => (content = c) });
    const { envelope, key } = await sealV2Item(content);
    assert.deepEqual(cborEncode(await openV2Item(envelope, key, true)), cborEncode(content));
    assert.deepEqual(cborEncode(cborDecode(cborEncode(content))), cborEncode(content));
  });

  it('refuses a value of a kind it can not show', async () => {
    const item = await makeItem(2, { content: (c) => (c.get('typeData') as Map<CborValue, CborValue>).set('username', 7) });
    assert.equal(await reasonOf(edit(2, item, { name: 'x' })), 'unknown_parts');
  });
});

describe('save: the format that fits the account', () => {
  it('never edits an item in the other format', async () => {
    assert.equal(await reasonOf(edit(2, await makeItem(1), { name: 'x' })), 'old_format');
    assert.equal(await reasonOf(edit(1, await makeItem(2), { name: 'x' })), 'old_format');
    const low = { ...accountOf(2), v2: { ...accountOf(2).v2!, securityVersion: 1 } };
    assert.equal(await reasonOf(buildEdit(asStored(await makeItem(2)), { name: 'x' }, low, NOW)), 'old_format');
    assert.equal(await reasonOf(buildCreate({ name: 'x' }, low)), 'old_format');
  });

  const all: LoginChanges = { name: 'N', username: 'u ', password: ' p', totp: 'T', notes: NOTES, uris: [{ was: null, uri: ' https://a.example.test' }, { was: null, uri: '' }] };
  it('makes a V1 login with its own key and a checksum for every address', async () => {
    const body = await buildCreate(all, accountOf(1));
    assert.ok(String(body.key).startsWith('2.') && !('data' in body));
    const { name, notes, login } = await readItem(body);
    assert.deepEqual([name, notes, login.username, login.password, login.totp], ['N', NOTES, 'u ', ' p', 'T']);
    assert.deepEqual(login.uris, [{ uri: ' https://a.example.test', uriChecksum: await checksum(' https://a.example.test'), match: null }]);
  });
  it('makes a sealed V2 login with nothing readable outside', async () => {
    const body = await buildCreate(all, accountOf(2));
    assert.ok(String(body.key).startsWith('7.') && !('name' in body) && !('login' in body));
    const { name, login } = await readItem(body);
    assert.deepEqual([name, login.username, login.password, login.uris], ['N', 'u ', ' p', [{ uri: ' https://a.example.test', match: null }]]);
  });
  it('wants a name, and refuses what is over the limit of the server', async () => {
    assert.equal(await reasonOf(buildCreate({ username: 'u' }, accountOf(1))), 'no_name');
    assert.equal(await reasonOf(buildCreate({ name: 'x', notes: 'n'.repeat(400_000) }, accountOf(2))), 'too_big');
  });
});

it('save: a failed check of the finished request is a refusal of its own', async (t) => {
  const item = await makeItem(1);
  const real = crypto.subtle.encrypt.bind(crypto.subtle);
  // The text gets another letter on its way into the encryption
  t.mock.method(crypto.subtle, 'encrypt', (alg: never, key: never, data: ArrayBuffer) => {
    const bytes = new Uint8Array(data.slice(0));
    bytes[0]! ^= 1;
    return real(alg, key, bytes);
  });
  assert.equal(await reasonOf(edit(1, item, { name: 'Other' })), 'self_check');
});

it('save: a sealed V2 item with an unknown version is refused as unknown_parts, not unreadable', async (t) => {
  const real = crypto.subtle.encrypt.bind(crypto.subtle);
  // Swap version "1" to "2" inside the sealed CBOR payload before GCM encrypts it.
  t.mock.method(crypto.subtle, 'encrypt', (alg: AlgorithmIdentifier, key: CryptoKey, data: BufferSource) => {
    const bytes = new Uint8Array(data as ArrayBuffer).slice();
    const text = new TextDecoder('latin1').decode(bytes);
    const at = text.indexOf('gversiona1');
    if (at >= 0) bytes[at + 9] = 0x32;
    return real(alg, key, bytes);
  });
  const item = await makeItem(2);
  t.mock.restoreAll();
  assert.equal(await reasonOf(readFormValues(asStored(item), accountOf(2))), 'unknown_parts');
  assert.equal(await reasonOf(edit(2, item, { name: 'Other' })), 'unknown_parts');
});
