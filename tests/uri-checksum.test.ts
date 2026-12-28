import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, it } from 'node:test';
import { bytesToBase64, concatBytes, randomBytes, utf8ToBytes } from '../src/crypto/bytes.js';
import {
  cborEncode,
  encryptV2Text,
  sealV2Item,
  wrapV1KeyWithV2,
  type CborValue,
} from '../src/crypto/cose.js';
import { encryptV1 } from '../src/crypto/enc-v1.js';
import {
  decryptLoginCopyValue,
  decryptLoginDetailMeta,
  decryptLoginSecret,
  decryptVaultForCore,
  decryptVaultItems,
  type AccountVersion,
  type RawCipher,
  type UnwrappedUserKey,
} from '../src/crypto/vault.js';

type ChecksumState = 'right' | 'wrong' | 'missing' | 'null' | 'empty';

const GOOD = 'https://good.example/login';
const ADDRESS = 'https://login.example/start';
const PROTECTION = { reprompt: false, viewPassword: true };

const checksum = (uri: string) => createHash('sha256').update(uri, 'utf8').digest('base64');

function accountKey(version: AccountVersion): UnwrappedUserKey {
  if (version === 1) return { version, rawKey: randomBytes(64) };
  const body = cborEncode(
    new Map<CborValue, CborValue>([
      [1, 4],
      [2, randomBytes(16)],
      [3, -70010],
      [4, [3, 4, 5, 6]],
      [-1, randomBytes(32)],
    ]),
  );
  const pad = Math.max(65 - body.length, 1);
  return { version, rawKey: concatBytes(body, new Uint8Array(pad).fill(pad)) };
}

async function wrapItemKey(itemKey: Uint8Array, outer: UnwrappedUserKey): Promise<string> {
  return outer.version === 1
    ? encryptV1(itemKey, outer.rawKey)
    : `7.${bytesToBase64(await wrapV1KeyWithV2(itemKey, outer.rawKey))}`;
}

/** A login with one address per checksum state, encrypted the way its key asks for. */
async function login(
  outer: UnwrappedUserKey,
  hasItemKey: boolean,
  addresses: [string, ChecksumState][],
): Promise<RawCipher> {
  const itemKey = hasItemKey ? randomBytes(64) : null;
  const enc = async (text: string) =>
    itemKey || outer.version === 1
      ? encryptV1(utf8ToBytes(text), itemKey ?? outer.rawKey)
      : `7.${bytesToBase64(await encryptV2Text(text, outer.rawKey))}`;
  const uris = [];
  for (const [uri, state] of addresses) {
    uris.push({
      uri: await enc(uri),
      match: null,
      ...(state === 'right' && { uriChecksum: await enc(checksum(uri)) }),
      ...(state === 'wrong' && { uriChecksum: await enc(checksum('https://other.example/')) }),
      ...(state === 'null' && { uriChecksum: null }),
      ...(state === 'empty' && { uriChecksum: '' }),
    });
  }
  return {
    id: 'login-1',
    type: 1,
    key: itemKey && (await wrapItemKey(itemKey, outer)),
    name: await enc('Checksum Login'),
    login: { username: await enc('sam'), password: await enc('made-up-password'), uris },
  };
}

/** Checks matching, the detail view, copying and the list together, so they can't drift apart. */
async function assertAddresses(
  cipher: RawCipher,
  key: UnwrappedUserKey,
  account: AccountVersion,
  expected: string[],
  omitted: number,
) {
  const [core] = await decryptVaultForCore([cipher], key, account);
  assert.equal(core?.failed, false);
  assert.deepEqual(core?.uris.map((u) => u.uri), expected, 'site matching');

  const detail = await decryptLoginDetailMeta(cipher, key, PROTECTION, account);
  assert.deepEqual(detail.uris.map((u) => u.uri), expected, 'detail view');
  assert.equal(detail.omittedUriCount, omitted);
  for (let index = 0; index <= expected.length; index++) {
    assert.equal(
      await decryptLoginCopyValue(cipher, key, { kind: 'uri', index }, account),
      expected[index] ?? null,
      'copy address',
    );
  }

  const [summary] = await decryptVaultItems([cipher], key, account);
  assert.equal(summary?.name, 'Checksum Login');
  assert.equal(summary?.username, 'sam');
  assert.equal(summary?.error, undefined);
  assert.equal(await decryptLoginSecret(cipher, key, { kind: 'password' }), 'made-up-password');
}

describe('Address checksum: missing counts as wrong for item keys and V2 accounts', () => {
  for (const account of [1, 2] as const) {
    for (const hasItemKey of [false, true]) {
      for (const state of ['right', 'wrong', 'missing', 'null', 'empty'] as const) {
        const legacy = account === 1 && !hasItemKey;
        const accepted = state === 'right' || (legacy && state !== 'wrong');
        it(`V${account} account, ${hasItemKey ? 'item key' : 'no item key'}, ${state} checksum: ${accepted ? 'kept' : 'left out'}`, async () => {
          const key = accountKey(account);
          const cipher = await login(key, hasItemKey, [[ADDRESS, state]]);
          await assertAddresses(cipher, key, account, accepted ? [ADDRESS] : [], accepted ? 0 : 1);
        });
      }
    }
  }

  it('keeps the good address of a login and leaves out only the bad one', async () => {
    for (const [account, hasItemKey, state] of [
      [1, true, 'missing'],
      [2, false, 'empty'],
      [2, true, 'missing'],
      [1, false, 'wrong'],
    ] as const) {
      const key = accountKey(account);
      const cipher = await login(key, hasItemKey, [[ADDRESS, state], [GOOD, 'right']]);
      await assertAddresses(cipher, key, account, [GOOD], 1);
    }
  });

  it('uses the kind of account, not the kind of key: an organisation key looks like V1', async () => {
    const orgKey = accountKey(1);
    const stripped = await login(orgKey, false, [[ADDRESS, 'missing']]);
    await assertAddresses(stripped, orgKey, 2, [], 1);
    await assertAddresses(stripped, orgKey, 1, [ADDRESS], 0);
    const right = await login(orgKey, false, [[ADDRESS, 'right']]);
    await assertAddresses(right, orgKey, 2, [ADDRESS], 0);
  });

  it('leaves sealed V2 items alone: their addresses need no checksum', async () => {
    const key = accountKey(2);
    const itemKey = randomBytes(64);
    const { envelope, key: cek } = await sealV2Item(
      new Map<CborValue, CborValue>([
        ['name', 'Checksum Login'],
        [
          'typeData',
          new Map<CborValue, CborValue>([
            ['type', 'login'],
            ['username', 'sam'],
            ['password', 'made-up-password'],
            ['uris', [new Map<CborValue, CborValue>([['uri', ADDRESS], ['match', null]])]],
          ]),
        ],
      ]),
    );
    const cipher: RawCipher = {
      ...(await login(key, true, [[GOOD, 'missing']])),
      key: await wrapItemKey(itemKey, key),
      data: JSON.stringify({
        format_version: 1,
        wrapped_cek: await encryptV1(cek, itemKey),
        envelope: bytesToBase64(envelope),
      }),
    };
    await assertAddresses(cipher, key, 2, [ADDRESS], 0);
  });

  it('checks V1 uriChecksum on the untrimmed address in both site matching and item detail, trimming only for display', async () => {
    const key = accountKey(2);
    const padded = `  ${ADDRESS}  `;
    const cipher = await login(key, false, [[padded, 'right']]);
    await assertAddresses(cipher, key, 2, [ADDRESS], 0);
  });
});
