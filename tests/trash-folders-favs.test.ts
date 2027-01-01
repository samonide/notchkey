import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  createFolder,
  deleteFolder,
  NetworkError,
  permanentDeleteCipher,
  renameFolder,
  restoreCipher,
  ServerError,
  SessionEndedError,
  softDeleteCipher,
} from '../src/api/client.js';
import { randomBytes } from '../src/crypto/bytes.js';
import {
  buildCipherOrgMetaPatch,
  decryptFolderName,
  encryptFolderName,
  FolderError,
  isTrashedCipher,
  MAX_FOLDER_NAME_LENGTH,
  partitionByTrash,
} from '../src/crypto/folders.js';
import type { UnwrappedUserKey } from '../src/crypto/vault.js';
import { makeV2UserKey } from './v2-account-keys.js';

const BASE = 'https://vault.example.test';
const TOKEN = 'secret-bearer-token-value-12345';

interface RecordedCall {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: string | null;
}

function makeMockFetch(responder: (call: RecordedCall) => Response): {
  fetchImpl: typeof fetch;
  calls: RecordedCall[];
} {
  const calls: RecordedCall[] = [];
  const fetchImpl: typeof fetch = async (input, init) => {
    const headers: Record<string, string> = {};
    if (init?.headers) {
      new Headers(init.headers).forEach((v, k) => {
        headers[k.toLowerCase()] = v;
      });
    }
    const call: RecordedCall = {
      url: String(input),
      method: init?.method ?? 'GET',
      headers,
      body: typeof init?.body === 'string' ? init.body : null,
    };
    calls.push(call);
    return responder(call);
  };
  return { fetchImpl, calls };
}

const jsonRes = (data: unknown, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json' },
  });

const makeV1Key = (): UnwrappedUserKey => ({ version: 1, rawKey: randomBytes(64) });
const makeV2Key = (): UnwrappedUserKey => ({ version: 2, rawKey: makeV2UserKey() });

describe('T1 #6 API client: Trash & Folders CRUD', () => {
  it('calls exact methods, paths, auth headers, and encodes IDs', async () => {
    const id = 'item+1:a@b';
    const encId = encodeURIComponent(id);
    const encName = '2.iv|ct|mac';
    const mock = makeMockFetch((call) => {
      if (call.url.endsWith('/restore')) return jsonRes({ id, deletedDate: null });
      if (call.url.endsWith('/api/folders') && call.method === 'POST') {
        return jsonRes({ id: 'fld-1', name: encName, revisionDate: '2027-01-01T00:00:00Z' });
      }
      if (call.url.includes('/api/folders/') && call.method === 'PUT') {
        return jsonRes({ id, name: encName, revisionDate: '2027-01-01T00:01:00Z' });
      }
      return new Response(null, { status: 204 });
    });

    await softDeleteCipher(BASE, TOKEN, id, mock.fetchImpl);
    const restored = await restoreCipher(BASE, TOKEN, id, mock.fetchImpl);
    await permanentDeleteCipher(BASE, TOKEN, id, mock.fetchImpl);
    const created = await createFolder(BASE, TOKEN, encName, mock.fetchImpl);
    const renamed = await renameFolder(BASE, TOKEN, id, encName, mock.fetchImpl);
    await deleteFolder(BASE, TOKEN, id, mock.fetchImpl);

    assert.deepEqual(restored, { id, deletedDate: null });
    assert.deepEqual(created, { id: 'fld-1', name: encName, revisionDate: '2027-01-01T00:00:00Z' });
    assert.deepEqual(renamed, { id, name: encName, revisionDate: '2027-01-01T00:01:00Z' });

    assert.deepEqual(
      mock.calls.map((c) => [c.method, c.url]),
      [
        ['PUT', `${BASE}/api/ciphers/${encId}/delete`],
        ['PUT', `${BASE}/api/ciphers/${encId}/restore`],
        ['DELETE', `${BASE}/api/ciphers/${encId}`],
        ['POST', `${BASE}/api/folders`],
        ['PUT', `${BASE}/api/folders/${encId}`],
        ['DELETE', `${BASE}/api/folders/${encId}`],
      ],
    );
    for (const c of mock.calls) {
      assert.equal(c.headers.authorization, `Bearer ${TOKEN}`);
      assert.ok(c.headers['bitwarden-client-version']);
    }
    assert.deepEqual(JSON.parse(mock.calls[3]!.body!), { name: encName });
    assert.deepEqual(JSON.parse(mock.calls[4]!.body!), { name: encName });
  });

  it('handles 204 empty responses cleanly on restoreCipher', async () => {
    const mock = makeMockFetch(() => new Response(null, { status: 204 }));
    assert.equal(await restoreCipher(BASE, TOKEN, 'cipher-1', mock.fetchImpl), null);
  });

  it('handles 200 empty body cleanly on softDelete/permanentDelete/deleteFolder', async () => {
    const mock = makeMockFetch(() => new Response('', { status: 200 }));
    await softDeleteCipher(BASE, TOKEN, 'cipher-1', mock.fetchImpl);
    await permanentDeleteCipher(BASE, TOKEN, 'cipher-1', mock.fetchImpl);
    await deleteFolder(BASE, TOKEN, 'folder-1', mock.fetchImpl);
    assert.equal(mock.calls.length, 3);
  });

  it('maps 401/404/429/500 cleanly with zero token or secret echo', async () => {
    const encName = '2.secret-folder-ct|iv|mac';
    const statuses: Array<[number, new (...args: never[]) => Error]> = [
      [401, SessionEndedError],
      [404, ServerError],
      [429, ServerError],
      [500, ServerError],
    ];
    for (const [status, ErrCls] of statuses) {
      const mock = makeMockFetch(() => jsonRes({ message: `leaked ${TOKEN} ${encName}` }, status));
      const ops = [
        () => softDeleteCipher(BASE, TOKEN, 'id-1', mock.fetchImpl),
        () => restoreCipher(BASE, TOKEN, 'id-1', mock.fetchImpl),
        () => permanentDeleteCipher(BASE, TOKEN, 'id-1', mock.fetchImpl),
        () => createFolder(BASE, TOKEN, encName, mock.fetchImpl),
        () => renameFolder(BASE, TOKEN, 'id-1', encName, mock.fetchImpl),
        () => deleteFolder(BASE, TOKEN, 'id-1', mock.fetchImpl),
      ];
      for (const op of ops) {
        await assert.rejects(op, (err: unknown) => {
          assert.ok(err instanceof ErrCls);
          assert.equal(err.message.includes(TOKEN), false);
          assert.equal(err.message.includes(encName), false);
          assert.equal(err.message.includes('id-1'), false);
          return true;
        });
      }
    }
  });

  it('rejects invalid IDs, empty tokens, empty folder names, and bad server URLs before fetch', async () => {
    const mock = makeMockFetch(() => jsonRes({}));
    const badIds = ['', '   ', ' lead', 'trail ', '.', '..', 'a/b', 'a\\b', 'a?b', 'a#b', 'a\nb', 'x'.repeat(129)];
    for (const badId of badIds) {
      await assert.rejects(() => softDeleteCipher(BASE, TOKEN, badId, mock.fetchImpl));
      await assert.rejects(() => restoreCipher(BASE, TOKEN, badId, mock.fetchImpl));
      await assert.rejects(() => permanentDeleteCipher(BASE, TOKEN, badId, mock.fetchImpl));
      await assert.rejects(() => renameFolder(BASE, TOKEN, badId, '2.a|b|c', mock.fetchImpl));
      await assert.rejects(() => deleteFolder(BASE, TOKEN, badId, mock.fetchImpl));
    }
    await assert.rejects(() => softDeleteCipher('javascript:alert(1)', TOKEN, 'id-1', mock.fetchImpl), NetworkError);
    await assert.rejects(() => createFolder(BASE, '', '2.a|b|c', mock.fetchImpl), SessionEndedError);
    await assert.rejects(() => createFolder(BASE, TOKEN, '   ', mock.fetchImpl));
    assert.equal(mock.calls.length, 0);
  });
});

describe('T1 #6 folder name encryption & org metadata helpers', () => {
  it('round-trips ASCII, Unicode, and trimmed folder names', async () => {
    const key = makeV1Key();
    for (const [input, expected] of [
      ['Work', 'Work'],
      ['  Personal  ', 'Personal'],
      ['銀行・金融 📁', '銀行・金融 📁'],
    ] as const) {
      const enc = await encryptFolderName(input, key);
      assert.ok(enc.startsWith('2.'));
      assert.equal(enc.includes(expected), false);
      assert.equal(await decryptFolderName(enc, key), expected);
    }
  });

  it('rejects empty, whitespace-only, oversized, and wrong-key inputs without leaking plaintext', async () => {
    const key = makeV1Key();
    const otherKey = makeV1Key();
    const secret = 'SuperSecretFolderName-XYZ';
    const tooLong = secret + 'a'.repeat(MAX_FOLDER_NAME_LENGTH);

    await assert.rejects(() => encryptFolderName('', key), (e: unknown) => e instanceof FolderError && e.code === 'empty_name');
    await assert.rejects(() => encryptFolderName('   \t\n ', key), (e: unknown) => e instanceof FolderError && e.code === 'empty_name');
    await assert.rejects(() => encryptFolderName(tooLong, key), (e: unknown) => {
      assert.ok(e instanceof FolderError && e.code === 'name_too_long');
      assert.equal(e.message.includes(secret), false);
      return true;
    });

    const enc = await encryptFolderName(secret, key);
    await assert.rejects(() => decryptFolderName(enc, otherKey), (e: unknown) => {
      assert.ok(e instanceof FolderError && e.code === 'decrypt_failed');
      assert.equal(e.message.includes(secret), false);
      assert.equal(e.message.includes(enc), false);
      return true;
    });

    const badV2Key: UnwrappedUserKey = { version: 2, rawKey: randomBytes(32) };
    const badV1Key: UnwrappedUserKey = { version: 1, rawKey: randomBytes(32) };
    const badVerKey = { version: 3, rawKey: randomBytes(64) } as unknown as UnwrappedUserKey;
    for (const badKey of [badV2Key, badV1Key, badVerKey]) {
      await assert.rejects(
        () => encryptFolderName('Work', badKey),
        (e: unknown) => e instanceof FolderError && e.code === 'unsupported_key_version',
      );
      await assert.rejects(
        () => decryptFolderName(enc, badKey),
        (e: unknown) => e instanceof FolderError && e.code === 'unsupported_key_version',
      );
    }
  });

  it('round-trips V2 (7.) folder names and rejects wrong keys and V1/V2 cross-version mismatches without leaking plaintext', async () => {
    const v1Key = makeV1Key();
    const v2Key = makeV2Key();
    const otherV2Key = makeV2Key();
    const secret = 'V2ConfidentialFolder-999';

    const encV2 = await encryptFolderName(`  ${secret}  `, v2Key);
    assert.ok(encV2.startsWith('7.'));
    assert.equal(encV2.includes(secret), false);
    assert.equal(await decryptFolderName(encV2, v2Key), secret);

    const uni = '暗号フォルダ 🔐';
    const encUni = await encryptFolderName(uni, v2Key);
    assert.equal(await decryptFolderName(encUni, v2Key), uni);

    await assert.rejects(() => decryptFolderName(encV2, otherV2Key), (e: unknown) => {
      assert.ok(e instanceof FolderError && e.code === 'decrypt_failed');
      assert.equal(e.message.includes(secret), false);
      assert.equal(e.message.includes(encV2), false);
      return true;
    });

    const encV1 = await encryptFolderName(secret, v1Key);
    await assert.rejects(() => decryptFolderName(encV2, v1Key), (e: unknown) => {
      assert.ok(e instanceof FolderError && e.code === 'decrypt_failed');
      assert.equal(e.message.includes(secret), false);
      return true;
    });
    await assert.rejects(() => decryptFolderName(encV1, v2Key), (e: unknown) => {
      assert.ok(e instanceof FolderError && e.code === 'decrypt_failed');
      assert.equal(e.message.includes(secret), false);
      return true;
    });
  });

  it('patches favorite & folderId without mutation, preserving unknown fields/attachments/fido2Credentials and stripping pollution keys', () => {
    const raw = JSON.parse(
      JSON.stringify({
        id: 'cipher-9',
        type: 1,
        favorite: false,
        folderId: 'folder-old',
        unknownTop: { keep: true, nestedArr: [1, 2] },
        attachments: [{ id: 'att-1', fileName: 'enc-name', extra: 'keep' }],
        login: {
          username: 'enc-user',
          password: 'enc-pass',
          fido2Credentials: [{ credentialId: 'cred-1', counter: '0' }],
          unknownLogin: 'preserve-me',
        },
      }),
    ) as Record<string, unknown>;
    const polluted = JSON.parse(
      '{"id":"cipher-9","type":1,"__proto__":{"polluted":true},"constructor":{"bad":1},"prototype":{"bad":2},"nested":{"ok":true,"__proto__":{"bad":3}}}',
    ) as Record<string, unknown>;

    const patched = buildCipherOrgMetaPatch(raw, { favorite: true, folderId: 'folder-new' });
    assert.equal(patched.favorite, true);
    assert.equal(patched.folderId, 'folder-new');
    assert.deepEqual(patched.unknownTop, { keep: true, nestedArr: [1, 2] });
    assert.deepEqual(patched.attachments, raw.attachments);
    assert.deepEqual(patched.login, raw.login);
    assert.equal(raw.favorite, false);
    assert.equal(raw.folderId, 'folder-old');
    assert.notEqual(patched.login, raw.login);
    assert.notEqual(patched.attachments, raw.attachments);

    const cleared = buildCipherOrgMetaPatch(patched, { folderId: null });
    assert.equal(cleared.favorite, true);
    assert.equal(cleared.folderId, null);

    const clean = buildCipherOrgMetaPatch(polluted, { favorite: true });
    assert.equal(Object.prototype.hasOwnProperty.call(clean, '__proto__'), false);
    assert.equal(Object.prototype.hasOwnProperty.call(clean, 'constructor'), false);
    assert.equal(Object.prototype.hasOwnProperty.call(clean, 'prototype'), false);
    assert.equal(Object.prototype.hasOwnProperty.call(clean.nested as object, '__proto__'), false);
    assert.equal(({} as { polluted?: boolean }).polluted, undefined);
    assert.equal((clean.nested as { ok?: boolean }).ok, true);

    const inheritedPatch = Object.create({ favorite: true, folderId: 'evil-inherited' }) as {
      favorite?: boolean;
      folderId?: string | null;
    };
    const untouched = buildCipherOrgMetaPatch(raw, inheritedPatch);
    assert.equal(untouched.favorite, false);
    assert.equal(untouched.folderId, 'folder-old');

    assert.throws(
      () => buildCipherOrgMetaPatch(raw, { folderId: '  ' }),
      (e: unknown) => e instanceof FolderError && e.code === 'invalid_folder_id',
    );
    assert.throws(
      () => buildCipherOrgMetaPatch(raw, { favorite: 'yes' as unknown as boolean }),
      (e: unknown) => e instanceof FolderError && e.code === 'invalid_input',
    );
  });

  it('partitions ciphers into active and trashed without mutating input or order', () => {
    const items = [
      { id: 'a', deletedDate: null },
      { id: 'b', deletedDate: '2027-01-01T00:00:00Z' },
      { id: 'c', deletedDate: undefined },
      { id: 'd', deletedDate: '' },
      { id: 'e', deletedDate: '   ' },
      { id: 'f', deletedDate: '2026-12-31T23:59:59Z' },
    ];
    assert.equal(isTrashedCipher(items[0]!), false);
    assert.equal(isTrashedCipher(items[1]!), true);
    assert.equal(isTrashedCipher(items[4]!), false);

    const { active, trashed } = partitionByTrash(items);
    assert.deepEqual(active.map((i) => i.id), ['a', 'c', 'd', 'e']);
    assert.deepEqual(trashed.map((i) => i.id), ['b', 'f']);
    assert.equal(items.length, 6);
  });
});
