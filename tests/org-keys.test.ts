import { describe, it, mock } from 'node:test';
import assert from 'node:assert/strict';
import { inspect } from 'node:util';
import official from './fixtures/official-shared-logins.json';
import {
  bytesToBase64,
  bytesToHex,
  concatBytes,
  randomBytes,
  toArrayBuffer,
  utf8ToBytes,
} from '../src/crypto/bytes.js';
import { cborEncode, xaesDerive, type CborValue } from '../src/crypto/cose.js';
import { encryptV1 } from '../src/crypto/enc-v1.js';
import { deriveMasterKey, stretchMasterKey } from '../src/crypto/kdf.js';
import {
  isSharedCipher,
  SharedLoginError,
  SharedLogins,
  type SharedProblem,
} from '../src/crypto/org-keys.js';
import {
  decryptLoginDetailMeta,
  unwrapUserKey,
  type RawCipher,
  type UnwrappedUserKey,
} from '../src/crypto/vault.js';

const PASSWORD = 'made-up-password';
const HIDDEN = 'made-up-hidden';
const TOTP = 'JBSWY3DPEHPK3PXP';
const open = (
  profile: unknown,
  userKey: UnwrappedUserKey,
  signal: AbortSignal = new AbortController().signal,
) => SharedLogins.open(profile, userKey, signal);
const enc = (text: string, key: Uint8Array) => encryptV1(utf8ToBytes(text), key);

async function rsaPair(modulusLength = 2048) {
  const pair = await crypto.subtle.generateKey(
    {
      name: 'RSA-OAEP',
      modulusLength,
      publicExponent: Uint8Array.of(1, 0, 1),
      hash: 'SHA-1',
    },
    true,
    ['encrypt', 'decrypt'],
  );
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
  return { publicKey: pair.publicKey, pkcs8 };
}

const rsa = await rsaPair();
const otherRsa = await rsaPair();

async function wrapFor(publicKey: CryptoKey, orgKey: Uint8Array): Promise<string> {
  const ct = await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, publicKey, toArrayBuffer(orgKey));
  return `4.${bytesToBase64(new Uint8Array(ct))}`;
}

const V2_KID = randomBytes(16);
const V2_KEY = randomBytes(32);

function v2UserKey(): UnwrappedUserKey {
  const body = cborEncode(
    new Map<CborValue, CborValue>([
      [1, 4],
      [2, V2_KID],
      [3, -70010],
      [4, [3, 4]],
      [-1, V2_KEY],
    ]),
  );
  const pad = Math.max(65 - body.length, 1);
  return { version: 2, rawKey: concatBytes(body, new Uint8Array(pad).fill(pad)) };
}

/** 284 is `application/pkcs8`, the content type in the official fixture. */
async function wrapPrivateV2(pkcs8: Uint8Array, contentType: CborValue = 284): Promise<string> {
  const header = cborEncode(
    new Map<CborValue, CborValue>([[1, -70010], [3, contentType], [4, V2_KID]]),
  );
  const nonce = randomBytes(24);
  const [key, iv] = await xaesDerive(V2_KEY, nonce, 'encrypt');
  const additionalData = toArrayBuffer(cborEncode(['Encrypt0', header, new Uint8Array()]));
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(iv), additionalData },
    key,
    toArrayBuffer(pkcs8),
  );
  const nonceHeader = new Map<CborValue, CborValue>([[5, nonce]]);
  return `7.${bytesToBase64(cborEncode([header, nonceHeader, new Uint8Array(ct)]))}`;
}

async function wrapPrivate(pkcs8: Uint8Array, userKey: UnwrappedUserKey): Promise<string> {
  return userKey.version === 1 ? encryptV1(pkcs8, userKey.rawKey) : wrapPrivateV2(pkcs8);
}

async function org(id: string, orgKey: Uint8Array, publicKey = rsa.publicKey) {
  return {
    id,
    name: `Org ${id}`,
    status: 2,
    enabled: true,
    key: await wrapFor(publicKey, orgKey),
  };
}

async function login(
  organizationId: string | null,
  outerKey: Uint8Array,
  extra: Record<string, unknown> = {},
): Promise<RawCipher> {
  const itemKey = randomBytes(64);
  return {
    id: `item-${organizationId}`,
    type: 1,
    organizationId,
    reprompt: 0,
    viewPassword: true,
    key: await encryptV1(itemKey, outerKey),
    name: await enc(`Login of ${organizationId}`, itemKey),
    notes: await enc('made-up note', itemKey),
    fields: [
      { type: 1, name: await enc('pin', itemKey), value: await enc(HIDDEN, itemKey) },
    ],
    login: {
      username: await enc('sam', itemKey),
      password: await enc(PASSWORD, itemKey),
      totp: await enc(TOTP, itemKey),
      uris: [
        {
          uri: await enc('https://login.example.test/', itemKey),
          uriChecksum: await enc(
            bytesToBase64(
              new Uint8Array(
                await crypto.subtle.digest(
                  'SHA-256',
                  toArrayBuffer(utf8ToBytes('https://login.example.test/')),
                ),
              ),
            ),
            itemKey,
          ),
          match: null,
        },
      ],
    },
    ...extra,
  } as RawCipher;
}

/** One account in organisations A and B, with one login in each. */
async function twoOrgs(userKey: UnwrappedUserKey = { version: 1, rawKey: randomBytes(64) }) {
  const keyA = randomBytes(64);
  const keyB = randomBytes(64);
  const profile = {
    privateKey: await wrapPrivate(rsa.pkcs8, userKey),
    organizations: [await org('A', keyA), await org('B', keyB)] as unknown[],
  };
  return { userKey, keyA, keyB, profile, a: await login('A', keyA), b: await login('B', keyB) };
}

function refused(run: Promise<unknown>, problem: SharedProblem, label?: string) {
  return assert.rejects(
    run,
    (err: unknown) => {
      assert.ok(err instanceof SharedLoginError, String(err));
      assert.equal(err.problem, problem, label);
      return true;
    },
    label,
  );
}

const problems = (shared: SharedLogins) =>
  Object.fromEntries(shared.organisations().map((o) => [o.id, o.problem]));

type Subtle = typeof crypto.subtle;

/** Records every buffer that held an opened key, and can act right after a decrypt or import. */
function watchKeys(after: (step: string) => void = () => {}) {
  const realDecrypt = crypto.subtle.decrypt.bind(crypto.subtle);
  const realImport = crypto.subtle.importKey.bind(crypto.subtle) as (
    ...args: unknown[]
  ) => Promise<CryptoKey>;
  const opened: Array<{ step: string; bytes: Uint8Array }> = [];
  const decrypt = mock.method(
    crypto.subtle,
    'decrypt',
    async (...args: Parameters<Subtle['decrypt']>) => {
      const plain = await realDecrypt(...args);
      const step = (args[0] as { name: string }).name;
      opened.push({ step, bytes: new Uint8Array(plain) });
      after(step);
      return plain;
    },
  );
  const importKey = mock.method(crypto.subtle, 'importKey', async (...args: unknown[]) => {
    if (args[0] === 'pkcs8') {
      opened.push({ step: 'pkcs8', bytes: new Uint8Array(args[1] as ArrayBuffer) });
    }
    try {
      return await realImport(...args);
    } finally {
      if (args[0] === 'pkcs8') after('pkcs8');
    }
  });
  return {
    of: (step: string) => opened.filter((o) => o.step === step).map((o) => o.bytes),
    restore: () => {
      decrypt.mock.restore();
      importKey.mock.restore();
    },
  };
}

const wiped = (bytes: Uint8Array) => bytes.every((b) => b === 0);

const flipByte = (encString: string) => {
  const at = encString.lastIndexOf('|') - 8;
  return encString.slice(0, at) + (encString[at] === 'A' ? 'B' : 'A') + encString.slice(at + 1);
};

describe('shared logins: opening', () => {
  for (const version of [1, 2] as const) {
    it(`opens every part of a login for a V${version} account`, async () => {
      const t = await twoOrgs(version === 2 ? v2UserKey() : undefined);
      const shared = await open(t.profile, t.userKey);
      assert.deepEqual(problems(shared), { A: null, B: null });

      const detail = await shared.detail(t.a);
      assert.equal(detail.name, 'Login of A');
      assert.equal(detail.username, 'sam');
      assert.equal(detail.organisation, 'Org A');
      assert.equal(detail.hasPassword, true);
      assert.doesNotMatch(JSON.stringify(detail), new RegExp(`${PASSWORD}|${HIDDEN}|${TOTP}`));
      assert.equal(await shared.value(t.a, { kind: 'password' }), PASSWORD);
      assert.equal(await shared.value(t.a, { kind: 'field', index: 0 }), HIDDEN);
      assert.equal(await shared.value(t.a, { kind: 'username' }), 'sam');
      assert.equal(await shared.value(t.a, { kind: 'notes' }), 'made-up note');
      assert.equal(await shared.totpKey(t.a), TOTP);
      assert.equal(t.a.organizationId, 'A', 'the caller’s item is not changed');
    });
  }

  it('uses the organisation key directly when an item has no key of its own', async () => {
    const t = await twoOrgs();
    const item = { ...t.a, key: null, name: await enc('No item key', t.keyA), notes: null, fields: null, login: null };
    const shared = await open(t.profile, t.userKey);
    assert.equal((await shared.detail(item)).name, 'No item key');
  });

  it('uses the account version, not the organisation key version, for missing uriChecksum', async () => {
    const v2 = await twoOrgs(v2UserKey());
    const v2Item = {
      ...v2.a,
      key: null,
      name: await enc('No item key', v2.keyA),
      notes: null,
      fields: null,
      login: {
        username: await enc('sam', v2.keyA),
        uris: [{ uri: await enc('https://login.example.test/', v2.keyA), match: null }],
      },
    } as RawCipher;
    const v2Shared = await open(v2.profile, v2.userKey);
    const [v2Row] = await v2Shared.listForCore([v2Item]);
    assert.deepEqual(v2Row?.uris, []);
    const v2Detail = await v2Shared.detail(v2Item);
    assert.deepEqual(v2Detail.uris, []);
    assert.equal(v2Detail.omittedUriCount, 1);
    assert.equal(await v2Shared.value(v2Item, { kind: 'uri', index: 0 }), null);

    const v1 = await twoOrgs();
    const v1Item = {
      ...v1.a,
      key: null,
      name: await enc('No item key', v1.keyA),
      notes: null,
      fields: null,
      login: {
        username: await enc('sam', v1.keyA),
        uris: [{ uri: await enc('https://login.example.test/', v1.keyA), match: null }],
      },
    } as RawCipher;
    const v1Shared = await open(v1.profile, v1.userKey);
    const [v1Row] = await v1Shared.listForCore([v1Item]);
    assert.equal(v1Row?.uris[0]?.uri, 'https://login.example.test/');
    const v1Detail = await v1Shared.detail(v1Item);
    assert.equal(v1Detail.uris[0]?.uri, 'https://login.example.test/');
    assert.equal(v1Detail.omittedUriCount, 0);
    assert.equal(
      await v1Shared.value(v1Item, { kind: 'uri', index: 0 }),
      'https://login.example.test/',
    );
  });

  for (const acct of official.accounts) {
    it(`opens what the official apps saved: ${acct.account}`, async () => {
      const master = await deriveMasterKey(acct.masterPassword, acct.email, {
        kdf: 0,
        iterations: acct.iterations,
      });
      const userKey = await unwrapUserKey(acct.profile.key, await stretchMasterKey(master));
      assert.equal(userKey.version, acct.account === 'member-new' ? 2 : 1);
      const shared = await open(acct.profile, userKey);
      const ciphers = acct.ciphers as RawCipher[];
      const items = ciphers.filter(isSharedCipher);
      assert.ok(items.length >= 2);
      assert.equal((await shared.listForCore(ciphers)).length, items.length);

      const expected = official.expected as Record<
        string,
        { username: string; password: string; uri: string; totp?: string; hidden?: string }
      >;
      for (const item of items) {
        const detail = await shared.detail(item);
        const want = expected[detail.name];
        assert.ok(want, 'the name is one of the saved ones');
        assert.equal(detail.username, want.username);
        assert.equal(detail.uris[0]?.uri, want.uri);
        assert.equal(detail.omittedUriCount, 0);
        assert.equal(await shared.totpKey(item), want.totp ?? null);
        if (item.viewPassword) {
          assert.equal(await shared.value(item, { kind: 'password' }), want.password);
          if (want.hidden) {
            assert.equal(await shared.value(item, { kind: 'field', index: 0 }), want.hidden);
          }
        } else {
          await refused(shared.value(item, { kind: 'password' }), 'not-allowed');
          await refused(shared.value(item, { kind: 'field', index: 0 }), 'not-allowed');
        }
        await assert.rejects(
          decryptLoginDetailMeta(item, userKey, { reprompt: false, viewPassword: true }, userKey.version),
          'the personal key does not open it',
        );
      }
    });
  }
});

describe('shared logins: after leaving an organisation', () => {
  for (const acct of official.leaving) {
    for (const after of acct.after) {
      it(`keeps nothing open for a ${after.state} member: ${acct.account}`, async () => {
        const master = await deriveMasterKey(acct.masterPassword, acct.email, {
          kdf: 0,
          iterations: acct.iterations,
        });
        const stretched = await stretchMasterKey(master);
        const oldItem = acct.before.ciphers[0] as RawCipher;
        const before = await open(
          acct.before.profile,
          await unwrapUserKey(acct.before.profile.key, stretched),
        );
        assert.equal(before.organisations().length, 1);
        assert.ok(await before.value(oldItem, { kind: 'password' }), 'it opened before');

        const now = await open(
          after.profile,
          await unwrapUserKey(after.profile.key, stretched),
        );
        assert.deepEqual(now.organisations(), []);
        assert.deepEqual(await now.listForCore(after.ciphers as RawCipher[]), []);
        await refused(now.detail(oldItem), 'unknown-organisation');
        await refused(now.value(oldItem, { kind: 'password' }), 'unknown-organisation');
        await refused(now.totpKey(oldItem), 'unknown-organisation');
      });
    }
  }
});

describe('shared logins: wrong keys stay closed', () => {
  it('never tries the personal key on a shared item', async () => {
    const t = await twoOrgs();
    const shared = await open(t.profile, t.userKey);
    const item = await login('A', t.userKey.rawKey);
    await refused(shared.detail(item), 'unreadable');
    await refused(shared.value(item, { kind: 'password' }), 'unreadable');
    await refused(shared.detail(await login('C', t.userKey.rawKey)), 'unknown-organisation');
    const [row] = await shared.listForCore([item]);
    assert.equal(row?.failed, true);
  });

  it('never tries an organisation key on a personal item', async () => {
    const t = await twoOrgs();
    const shared = await open(t.profile, t.userKey);
    const personal = await login(null, t.keyA);
    assert.equal(isSharedCipher(personal), false);
    assert.equal(isSharedCipher(t.a), true);
    await refused(shared.detail(personal), 'unknown-organisation');
    assert.deepEqual(await shared.listForCore([personal]), []);
  });

  it('treats an odd organisation id as shared and closed', async () => {
    const t = await twoOrgs();
    const shared = await open(t.profile, t.userKey);
    for (const id of ['', ' ', ' A', 5, true, {}, ['A']]) {
      const item = { ...t.a, organizationId: id } as unknown as RawCipher;
      assert.equal(isSharedCipher(item), true, inspect(id));
      await refused(shared.detail(item), 'unknown-organisation', inspect(id));
    }
  });

  it('refuses items whose organisation ids were swapped', async () => {
    const t = await twoOrgs();
    const shared = await open(t.profile, t.userKey);
    await refused(shared.detail({ ...t.a, organizationId: 'B' }), 'unreadable');
    await refused(shared.value({ ...t.b, organizationId: 'A' }, { kind: 'password' }), 'unreadable');
  });

  it('refuses items when the ids of two organisation keys were swapped', async () => {
    const t = await twoOrgs();
    const [a, b] = t.profile.organizations as Array<Record<string, unknown>>;
    const shared = await open(
      { ...t.profile, organizations: [{ ...a, key: b!.key }, { ...b, key: a!.key }] },
      t.userKey,
    );
    await refused(shared.detail(t.a), 'unreadable');
    await refused(shared.detail(t.b), 'unreadable');
  });

  it('refuses unknown or wrong-length item keys', async () => {
    const t = await twoOrgs();
    const shared = await open(t.profile, t.userKey);
    const keys = [
      await encryptV1(randomBytes(63), t.keyA),
      await encryptV1(randomBytes(32), t.keyA),
      flipByte(t.a.key!),
      `0.${t.a.key!.slice(2)}`,
      `7.${t.a.key!.slice(2)}`,
      `99.${t.a.key!.slice(2)}`,
      'nonsense',
    ];
    for (const key of keys) {
      await refused(shared.detail({ ...t.a, key }), 'unreadable', key.slice(0, 8));
    }
    assert.equal((await shared.detail(t.a)).name, 'Login of A');
  });
});

describe('shared logins: one bad organisation never affects another', () => {
  it('closes only the broken one', async () => {
    const t = await twoOrgs();
    const good = t.profile.organizations[1];
    const a = t.profile.organizations[0] as Record<string, unknown>;
    const body = (a.key as string).slice(2);
    const keyOf = async (bytes: Uint8Array) => ({ ...a, key: await wrapFor(rsa.publicKey, bytes) });
    const cases: Array<[string, unknown, SharedProblem]> = [
      ['other account’s key', await org('A', t.keyA, otherRsa.publicKey), 'organisation-key'],
      ['63 bytes', await keyOf(randomBytes(63)), 'organisation-key'],
      ['65 bytes', await keyOf(randomBytes(65)), 'organisation-key'],
      ['32 bytes', await keyOf(randomBytes(32)), 'organisation-key'],
      ['empty', await keyOf(new Uint8Array()), 'organisation-key'],
      ['V2 key', await keyOf(v2UserKey().rawKey), 'organisation-key'],
      ['type 2', { ...a, key: await encryptV1(t.keyA, t.userKey.rawKey) }, 'organisation-key'],
      ['type 3', { ...a, key: `3.${body}` }, 'organisation-key'],
      ['type 6', { ...a, key: `6.${body}|${body}` }, 'organisation-key'],
      ['type 99', { ...a, key: `99.${body}` }, 'organisation-key'],
      ['type 04', { ...a, key: `04.${body}` }, 'organisation-key'],
      ['cut short', { ...a, key: `4.${body.slice(0, 100)}` }, 'organisation-key'],
      ['trailing data', { ...a, key: `4.${body}\n` }, 'organisation-key'],
      ['not base64', { ...a, key: '4.***' }, 'organisation-key'],
      ['no key', { ...a, key: null }, 'organisation-key'],
      ['number key', { ...a, key: 4 }, 'organisation-key'],
      ['invited', { ...a, status: 0 }, 'organisation-unavailable'],
      ['accepted', { ...a, status: 1 }, 'organisation-unavailable'],
      ['revoked', { ...a, status: -1 }, 'organisation-unavailable'],
      ['status as text', { ...a, status: '2' }, 'organisation-unavailable'],
      ['no status', { ...a, status: undefined }, 'organisation-unavailable'],
      ['turned off', { ...a, enabled: false }, 'organisation-unavailable'],
      ['enabled missing', { ...a, enabled: undefined }, 'organisation-unavailable'],
    ];
    for (const [label, bad, problem] of cases) {
      for (const organizations of [[bad, good], [good, bad]]) {
        const shared = await open({ ...t.profile, organizations }, t.userKey);
        assert.deepEqual(problems(shared), { A: problem, B: null }, label);
        await refused(shared.detail(t.a), problem, label);
        assert.equal(await shared.value(t.b, { kind: 'password' }), PASSWORD, label);
        const rows = await shared.listForCore([t.a, t.b]);
        assert.deepEqual(rows.map((r) => [r.id, r.failed]), [['item-A', true], ['item-B', false]]);
      }
    }
  });

  it('skips entries that are not organisations', async () => {
    const t = await twoOrgs();
    const good = t.profile.organizations[1];
    for (const bad of [null, undefined, 7, 'A', [], {}, { id: 5 }, { id: '' }]) {
      const shared = await open({ ...t.profile, organizations: [bad, good] }, t.userKey);
      assert.deepEqual(problems(shared), { B: null });
      assert.equal((await shared.detail(t.b)).name, 'Login of B');
    }
    for (const profile of [null, undefined, 'x', {}, { organizations: null }, { organizations: {} }]) {
      assert.deepEqual((await open(profile, t.userKey)).organisations(), []);
    }
  });

  it('keeps one unreadable item from hiding the others, and leaves out the bin', async () => {
    const t = await twoOrgs();
    const shared = await open(t.profile, t.userKey);
    const rows = await shared.listForCore([
      { ...t.a, id: 'broken', name: flipByte(t.a.name!) },
      t.a,
      { ...t.b, id: 'bin', deletedDate: '2026-12-28T00:00:00Z' },
      { ...t.b, id: 'bin-unknown', organizationId: 'C', deletedDate: '2026-12-28T00:00:00Z' },
      null as unknown as RawCipher,
    ]);
    assert.deepEqual(rows.map((r) => [r.id, r.failed]), [['broken', true], ['item-A', false]]);
    assert.equal(rows[1]!.uris[0]!.uri, 'https://login.example.test/');
  });
});

describe('shared logins: repeated organisation', () => {
  it('keeps the entry that opened, whatever the repeat says', async () => {
    const t = await twoOrgs();
    const [a, b] = t.profile.organizations as Array<Record<string, unknown>>;
    const off = { ...a, name: 'Repeat', status: 0 };
    const noKey = { ...a, name: 'Repeat', key: null };
    const otherKey = { ...a, name: 'Repeat', key: b!.key };
    for (const organizations of [[a, off], [off, a], [a, noKey], [noKey, a], [a, otherKey]]) {
      const shared = await open({ ...t.profile, organizations }, t.userKey);
      assert.deepEqual(shared.organisations(), [{ id: 'A', name: 'Org A', problem: null }]);
      assert.equal((await shared.detail(t.a)).name, 'Login of A');
    }
  });
});

describe('shared logins: list rows', () => {
  it('marks every row as shared: opened, unreadable and closed ones', async () => {
    const t = await twoOrgs();
    const shared = await open(t.profile, t.userKey);
    const rows = await shared.listForCore([
      t.a,
      { ...t.a, id: 'unreadable', name: flipByte(t.a.name!) },
      { ...t.a, id: 'unknown', organizationId: 'C' },
    ]);
    assert.deepEqual(
      rows.map((r) => [r.id, r.failed, r.shared]),
      [['item-A', false, true], ['unreadable', true, true], ['unknown', true, true]],
    );
  });
});

describe('shared logins: private key format', () => {
  it('accepts only text that starts with exactly 2. or 7.', async () => {
    const v1 = await twoOrgs();
    const v2 = await twoOrgs(v2UserKey());
    for (const [t, type] of [[v1, '2'], [v2, '7']] as const) {
      const body = t.profile.privateKey.slice(2);
      const prefixes = [`0${type}`, `0x${type}`, ` ${type}`, `${type} `, `+${type}`, `${type}e0`];
      for (const prefix of prefixes) {
        const shared = await open({ ...t.profile, privateKey: `${prefix}.${body}` }, t.userKey);
        assert.deepEqual(problems(shared), { A: 'account-key', B: 'account-key' }, prefix);
      }
    }
  });

  it('accepts only the official content type inside 7.', async () => {
    const t = await twoOrgs(v2UserKey());
    const types: CborValue[] = [
      'application/x.bitwarden.legacy-key',
      'application/x.bitwarden.utf8-padded',
      'application/pkcs8',
      '284',
      101,
      283,
      null,
    ];
    for (const contentType of types) {
      const privateKey = await wrapPrivateV2(rsa.pkcs8, contentType);
      const shared = await open({ ...t.profile, privateKey }, t.userKey);
      assert.deepEqual(problems(shared), { A: 'account-key', B: 'account-key' }, inspect(contentType));
    }
  });
});

describe('shared logins: damaged private key', () => {
  it('closes every organisation without throwing', async () => {
    const t = await twoOrgs();
    const v2 = v2UserKey();
    const small = await rsaPair(1024);
    const wrap = (bytes: Uint8Array) => encryptV1(bytes, t.userKey.rawKey);
    const cases: Array<[string, unknown, UnwrappedUserKey]> = [
      ['flipped byte', flipByte(t.profile.privateKey), t.userKey],
      ['missing', null, t.userKey],
      ['not text', 7, t.userKey],
      ['nonsense', 'nonsense', t.userKey],
      ['unknown type', `9.${t.profile.privateKey.slice(2)}`, t.userKey],
      ['wrapped by another key', await encryptV1(rsa.pkcs8, randomBytes(64)), t.userKey],
      ['cut short inside', await wrap(rsa.pkcs8.slice(0, 600)), t.userKey],
      ['a symmetric key inside', await wrap(randomBytes(64)), t.userKey],
      ['1024-bit RSA', await wrap(small.pkcs8), t.userKey],
      ['old format in a V2 account', await wrap(rsa.pkcs8), v2],
      ['new format in a V1 account', await wrapPrivate(rsa.pkcs8, v2), t.userKey],
    ];
    for (const [label, privateKey, userKey] of cases) {
      const shared = await open({ ...t.profile, privateKey }, userKey);
      assert.deepEqual(problems(shared), { A: 'account-key', B: 'account-key' }, label);
      await refused(shared.detail(t.a), 'account-key', label);
      assert.equal((await shared.listForCore([t.a]))[0]!.failed, true, label);
    }
  });
});

describe('shared logins: rights', () => {
  it('needs a clear yes before a password or hidden field is given', async () => {
    const t = await twoOrgs();
    const shared = await open(t.profile, t.userKey);
    for (const viewPassword of [false, null, undefined]) {
      const label = inspect(viewPassword);
      const item = { ...t.a, viewPassword } as unknown as RawCipher;
      await refused(shared.value(item, { kind: 'password' }), 'not-allowed', label);
      await refused(shared.value(item, { kind: 'field', index: 0 }), 'not-allowed', label);
      const detail = await shared.detail(item);
      assert.equal(detail.viewPassword, false, label);
      assert.doesNotMatch(JSON.stringify(detail), new RegExp(`${PASSWORD}|${HIDDEN}`));
      assert.equal(await shared.value(item, { kind: 'username' }), 'sam', label);
      assert.equal(await shared.totpKey(item), TOTP, label);
    }
    for (const viewPassword of ['true', 1, 0, {}, []]) {
      const label = inspect(viewPassword);
      const item = { ...t.a, viewPassword } as unknown as RawCipher;
      await refused(shared.value(item, { kind: 'password' }), 'unknown-protection', label);
      await refused(shared.value(item, { kind: 'field', index: 0 }), 'unknown-protection', label);
      await refused(shared.detail(item), 'unknown-protection', label);
    }
    const missing = { ...t.a };
    delete missing.viewPassword;
    await refused(shared.value(missing, { kind: 'password' }), 'not-allowed');
  });

  it('passes on the master password question and refuses odd values', async () => {
    const t = await twoOrgs();
    const shared = await open(t.profile, t.userKey);
    assert.equal((await shared.detail({ ...t.a, reprompt: 1 })).reprompt, true);
    for (const reprompt of [2, '1', true]) {
      const item = { ...t.a, reprompt } as unknown as RawCipher;
      await refused(shared.detail(item), 'unknown-protection');
      await refused(shared.value(item, { kind: 'password' }), 'unknown-protection');
      await refused(shared.totpKey(item), 'unknown-protection');
    }
  });

  it('opens logins only', async () => {
    const t = await twoOrgs();
    const shared = await open(t.profile, t.userKey);
    await refused(shared.detail({ ...t.a, type: 3 }), 'not-a-login');
  });
});

describe('shared logins: keys stay inside', () => {
  it('shows no key or value in errors, logs or a printed object', async () => {
    const t = await twoOrgs();
    const logs = (['log', 'info', 'warn', 'error', 'debug'] as const).map((m) =>
      mock.method(console, m, () => {}),
    );
    try {
      const shared = await open(t.profile, t.userKey);
      const seen: string[] = [inspect(shared, { showHidden: true, depth: 9 }), JSON.stringify(shared)];
      const bad = [
        { ...t.a, organizationId: 'B' },
        { ...t.a, organizationId: 'C' },
        { ...t.a, viewPassword: false },
        { ...t.a, data: '{"format_version":1,"wrapped_cek":oops' },
        { ...t.a, login: { password: flipByte(t.a.login!.password!) } },
      ];
      for (const item of bad) {
        const err: unknown = await shared.value(item, { kind: 'password' }).then(
          () => assert.fail('expected a refusal'),
          (e: unknown) => e,
        );
        assert.ok(err instanceof SharedLoginError);
        assert.equal(err.cause, undefined);
        assert.equal(err.message, `Shared login refused: ${err.problem}`);
        seen.push(inspect(err, { showHidden: true, depth: 9 }));
      }
      const text = seen.join('\n');
      for (const secret of [t.keyA, t.keyB, t.userKey.rawKey, rsa.pkcs8]) {
        assert.ok(!text.includes(bytesToBase64(secret).slice(0, 40)));
        assert.ok(!text.includes(bytesToHex(secret).slice(0, 40)));
      }
      assert.doesNotMatch(text, /Uint8Array|CryptoKey|oops/);
      assert.ok(!text.includes(PASSWORD));
      for (const log of logs) assert.equal(log.mock.callCount(), 0);
    } finally {
      for (const log of logs) log.mock.restore();
    }
  });

  it('gives no answer after closing, also when work was already running', async () => {
    const t = await twoOrgs();
    const shared = await open(t.profile, t.userKey);
    const running = [
      refused(shared.detail(t.a), 'closed'),
      refused(shared.value(t.a, { kind: 'password' }), 'closed'),
      refused(shared.totpKey(t.a), 'closed'),
      refused(shared.listForCore([t.a, t.b]), 'closed'),
    ];
    shared.close();
    await Promise.all(running);
    assert.deepEqual(shared.organisations(), []);
    await refused(shared.detail(t.b), 'closed');
    await refused(shared.listForCore([]), 'closed');
  });

  it('drops a value that was opened just before closing', async () => {
    const t = await twoOrgs();
    const shared = await open(t.profile, t.userKey);
    const real = crypto.subtle.decrypt.bind(crypto.subtle);
    let calls = 0;
    const decrypt = mock.method(crypto.subtle, 'decrypt', async (...args: Parameters<typeof real>) => {
      const plain = await real(...args);
      // The item key comes first, the 2FA key second and last.
      if (++calls === 2) shared.close();
      return plain;
    });
    try {
      await refused(shared.totpKey(t.a), 'closed');
      assert.equal(calls, 2);
    } finally {
      decrypt.mock.restore();
    }
  });
});

describe('shared logins: lock while opening', () => {
  for (const lockAt of [1, 2]) {
    it(`gives no keys when the lock comes during RSA step ${lockAt}`, async () => {
      const t = await twoOrgs();
      const lock = new AbortController();
      let steps = 0;
      const keys = watchKeys((step) => {
        if (step !== 'RSA-OAEP' || ++steps !== lockAt) return;
        t.userKey.rawKey.fill(0);
        lock.abort();
      });
      try {
        await refused(open(t.profile, t.userKey, lock.signal), 'closed');
        assert.equal(keys.of('RSA-OAEP').length, lockAt, 'no further key is opened');
        assert.ok(keys.of('RSA-OAEP').every(wiped));
      } finally {
        keys.restore();
      }
    });
  }

  it('stops when the lock comes during the private key step', async () => {
    const t = await twoOrgs();
    const organizations = t.profile.organizations.map((o) => ({ ...(o as object), status: 0 }));
    for (const profile of [t.profile, { ...t.profile, organizations }]) {
      const lock = new AbortController();
      const keys = watchKeys((step) => step === 'pkcs8' && lock.abort());
      try {
        await refused(open(profile, t.userKey, lock.signal), 'closed');
        assert.equal(keys.of('RSA-OAEP').length, 0);
      } finally {
        keys.restore();
      }
    }
  });

  it('opens nothing when already locked', async () => {
    const t = await twoOrgs();
    const keys = watchKeys();
    try {
      await refused(open(t.profile, t.userKey, AbortSignal.abort()), 'closed');
      await refused(open({}, t.userKey, AbortSignal.abort()), 'closed');
      assert.equal(keys.of('AES-CBC').length, 0);
    } finally {
      keys.restore();
    }
  });

  it('closes and wipes when the lock comes after opening', async () => {
    const t = await twoOrgs();
    const lock = new AbortController();
    const keys = watchKeys();
    try {
      const shared = await open(t.profile, t.userKey, lock.signal);
      lock.abort();
      assert.ok(keys.of('RSA-OAEP').every(wiped));
      await refused(shared.detail(t.a), 'closed');
    } finally {
      keys.restore();
    }
  });
});

describe('shared logins: wiping', () => {
  for (const version of [1, 2] as const) {
    it(`wipes both copies of a V${version} account's private key`, async () => {
      const t = await twoOrgs(version === 2 ? v2UserKey() : undefined);
      const small = await rsaPair(1024);
      const cases: Array<[Uint8Array, SharedProblem | null]> = [
        [rsa.pkcs8, null],
        [small.pkcs8, 'account-key'],
        [rsa.pkcs8.slice(0, 600), 'account-key'],
      ];
      for (const [pkcs8, problem] of cases) {
        const privateKey = await wrapPrivate(pkcs8, t.userKey);
        const keys = watchKeys();
        try {
          const shared = await open({ ...t.profile, privateKey }, t.userKey);
          assert.equal(problems(shared).A, problem);
          const source = keys.of(version === 1 ? 'AES-CBC' : 'AES-GCM');
          const copy = keys.of('pkcs8');
          assert.deepEqual([source.length, copy.length], [1, 1]);
          assert.ok(wiped(source[0]!), 'the opened private key');
          assert.ok(wiped(copy[0]!), 'the copy given to importKey');
        } finally {
          keys.restore();
        }
      }
    });
  }

  it('wipes organisation keys on close, and one of the wrong length at once', async () => {
    const t = await twoOrgs();
    const [a, b] = t.profile.organizations as Array<Record<string, unknown>>;
    const long = { ...a, key: await wrapFor(rsa.publicKey, new Uint8Array(65).fill(7)) };
    const keys = watchKeys();
    try {
      const shared = await open({ ...t.profile, organizations: [long, b] }, t.userKey);
      const [wrong, good] = keys.of('RSA-OAEP');
      assert.equal(wrong!.length, 65);
      assert.ok(wiped(wrong!));
      assert.deepEqual(good, t.keyB);
      shared.close();
      assert.ok(wiped(good!));
    } finally {
      keys.restore();
    }
  });
});

describe('shared logins: speed', () => {
  it('opens each organisation key once for 1,000 items', async (ctx) => {
    const t = await twoOrgs();
    const ciphers: RawCipher[] = [];
    for (let i = 0; i < 500; i++) {
      ciphers.push({ ...(await login('A', t.keyA)), id: `a${i}` });
      ciphers.push({ ...(await login('B', t.keyB)), id: `b${i}` });
    }
    const decrypt = mock.method(crypto.subtle, 'decrypt');
    try {
      const start = performance.now();
      const shared = await open(t.profile, t.userKey);
      const opened = performance.now();
      const rows = await shared.listForCore(ciphers);
      const listed = performance.now();
      assert.equal(rows.filter((r) => !r.failed).length, 1000);
      const rsaCalls = decrypt.mock.calls.filter(
        (c) => (c.arguments[0] as { name?: string }).name === 'RSA-OAEP',
      );
      assert.equal(rsaCalls.length, 2);
      ctx.diagnostic(
        `2 organisation keys: ${(opened - start).toFixed(1)} ms, 1,000 items: ${(listed - opened).toFixed(0)} ms`,
      );
    } finally {
      decrypt.mock.restore();
    }
  });
});
