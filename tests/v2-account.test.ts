import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createBackgroundController } from '../src/background/controller.js';
import { base64ToBytes, bytesToBase64, randomBytes, utf8ToBytes } from '../src/crypto/bytes.js';
import { encryptV1 } from '../src/crypto/enc-v1.js';
import { deriveMasterKey, stretchMasterKey } from '../src/crypto/kdf.js';
import { unwrapUserKey } from '../src/crypto/vault.js';
import { cborDecode, cborEncode, encryptV2Text, parseV2Key, type CborValue } from '../src/crypto/cose.js';
import type { WebExtApi } from '../src/platform/ext.js';
import type { BgItemRequest, BgRequest, BgResponse, PopupStateSnapshot } from '../src/types/messages.js';
import { makeV2UserKey, signedAccountKeys, signingKeyBytes, wrapWithUserKey } from './v2-account-keys.js';

type Json = Record<string, any>;
const SERVER = 'https://vault.example.test';
const EMAIL = 'alice@example.test';
const PASSWORD = 'made-up master password 1';
const NEW_PASSWORD = 'made-up master password 2';
const KDF = { kdf: 0 as const, iterations: 600_000 };
const V1_KEYS = {
  publicKeyEncryptionKeyPair: { wrappedPrivateKey: '2.AAAA|AAAA|AAAA', publicKey: 'AAAA', signedPublicKey: null },
  signatureKeyPair: null,
  securityState: null,
};
const OFFICIAL: Json = JSON.parse(
  fs.readFileSync(path.join(process.cwd(), 'tests', 'fixtures', 'official-v2-account.json'), 'utf8'),
);

// --- Made-up server and browser -------------------------------------------------------------

const stretchedFor = async (password: string, email = EMAIL) =>
  stretchMasterKey(await deriveMasterKey(password, email, KDF));

const RAW = { v1: randomBytes(64), v2: makeV2UserKey() };
const WRAPPED = {
  v1: await encryptV1(RAW.v1, await stretchedFor(PASSWORD)),
  v2: await encryptV1(RAW.v2, await stretchedFor(PASSWORD)),
  v1New: await encryptV1(RAW.v1, await stretchedFor(NEW_PASSWORD)),
  v2New: await encryptV1(RAW.v2, await stretchedFor(NEW_PASSWORD)),
};
const GOOD = await signedAccountKeys({ userKey: RAW.v2 });
const NEWER = await signedAccountKeys({ userKey: RAW.v2, version: 3 });
/** A real key change: made with the user key */
const OTHER = await signedAccountKeys({ userKey: RAW.v2, seed: 9 });

async function login(version: 1 | 2, name: string): Promise<Json> {
  const enc = async (text: string) =>
    version === 1
      ? encryptV1(utf8ToBytes(text), RAW.v1)
      : `7.${bytesToBase64(await encryptV2Text(text, RAW.v2))}`;
  return {
    id: 'login-1',
    type: 1,
    name: await enc(name),
    login: { username: await enc('alice'), password: await enc(`password of ${name}`), uris: [] },
  };
}
const LOGINS = {
  v1: [await login(1, 'Saved login')],
  v2: [await login(2, 'Saved login')],
  v2Next: [await login(2, 'Later login')],
};

/** What the server answers next. Tests change it between requests. */
function makeServer(version: 1 | 2) {
  const server = {
    email: EMAIL,
    key: version === 2 ? WRAPPED.v2 : WRAPPED.v1,
    /** Password the server accepts */
    password: PASSWORD,
    keys: (version === 2 ? GOOD : V1_KEYS) as Json | null | undefined,
    /** Only for the sync, when it differs from the sign-in */
    syncKeys: undefined as Json | null | undefined,
    ciphers: version === 2 ? LOGINS.v2 : LOGINS.v1,
    refreshWorks: true,
    syncs: 0,
    onSync: undefined as (() => Promise<void>) | undefined,
    /** Runs before a sign-in with a password is answered */
    onToken: undefined as (() => Promise<void>) | undefined,
  };
  const reply = (status: number, body: unknown) =>
    new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
  const fetchImpl = (async (input: unknown, init?: RequestInit) => {
    const url = String(input);
    if (url.includes('/prelogin')) return reply(200, { kdf: 0, kdfIterations: KDF.iterations });
    if (url.endsWith('/identity/connect/token')) {
      if (String(init?.body).includes('grant_type=refresh_token')) {
        return server.refreshWorks
          ? reply(200, { access_token: 'access', refresh_token: 'refresh' })
          : reply(400, { error: 'invalid_grant' });
      }
      await server.onToken?.();
      return reply(200, {
        access_token: 'access',
        refresh_token: 'refresh',
        Key: server.key,
        PrivateKey: server.keys?.publicKeyEncryptionKeyPair?.wrappedPrivateKey ?? null,
        ...(server.keys !== undefined && { AccountKeys: server.keys }),
      });
    }
    if (url.endsWith('/api/sync')) {
      server.syncs++;
      await server.onSync?.();
      const keys = server.syncKeys === undefined ? server.keys : server.syncKeys;
      return reply(200, {
        profile: {
          key: server.key,
          privateKey: keys?.publicKeyEncryptionKeyPair?.wrappedPrivateKey ?? null,
          ...(keys !== undefined && { accountKeys: keys }),
        },
        ciphers: server.ciphers,
      });
    }
    return reply(404, {});
  }) as typeof fetch;
  return { server, fetchImpl };
}

function makeBrowser(kind: 'chrome' | 'firefox' = 'firefox') {
  const local = new Map<string, any>();
  const session = new Map<string, any>();
  const files = new Map<string, string>();
  const fail = { localSet: false, opfsWrite: '', opfsRead: '', opfs: false as boolean | 'hangs' };
  const area = (map: Map<string, any>, isLocal: boolean) => ({
    async get(keys?: string | string[] | null) {
      const list = keys == null ? [...map.keys()] : Array.isArray(keys) ? keys : [keys];
      return Object.fromEntries(list.filter((k) => map.has(k)).map((k) => [k, structuredClone(map.get(k))]));
    },
    async set(items: Json) {
      if (isLocal && fail.localSet) throw new Error('no space');
      for (const [k, v] of Object.entries(items)) map.set(k, structuredClone(v));
    },
    async remove(keys: string | string[]) {
      for (const k of Array.isArray(keys) ? keys : [keys]) map.delete(k);
    },
    async clear() {
      map.clear();
    },
  });
  const ext = {
    storage: { local: area(local, true), session: area(session, false) },
    alarms: { create() {}, async clear() { return true; }, onAlarm: { addListener() {} } },
    permissions: { async contains() { return true; }, async request() { return true; } },
    runtime: {
      async sendMessage() {},
      getURL: (p: string) => `${kind === 'chrome' ? 'chrome' : 'moz'}-extension://testid/${p}`,
      onMessage: { addListener() {} },
    },
  } as unknown as WebExtApi;

  const notFound = () => Object.assign(new Error('not found'), { name: 'NotFoundError' });
  const handle = (first: string) => {
    let name = first;
    return {
      async getFile() {
        if (fail.opfsRead === name) throw new Error('read failed');
        return new File([files.get(name)!], name);
      },
      async createWritable() {
        let text = '';
        return {
          async write(chunk: string) { text += chunk; },
          async close() {
            if (fail.opfsWrite === name) throw new Error('no space');
            files.set(name, text);
          },
          async abort() {},
        };
      },
      async move(to: string) {
        files.set(to, files.get(name)!);
        files.delete(name);
        name = to;
      },
    };
  };
  const root = {
    async getFileHandle(name: string, opts?: { create?: boolean }) {
      if (!files.has(name)) {
        if (!opts?.create) throw notFound();
        files.set(name, '');
      }
      return handle(name);
    },
    async *keys() {
      yield* [...files.keys()];
    },
    async removeEntry(name: string) {
      if (!files.delete(name)) throw notFound();
    },
  };
  const getDirectory = async () => {
    if (fail.opfs === 'hangs') return new Promise<never>(() => {});
    if (fail.opfs) throw new Error('not available');
    return root;
  };
  Object.defineProperty(globalThis, 'navigator', {
    configurable: true,
    value: kind === 'chrome' ? { storage: { getDirectory } } : {},
  });
  return { ext, local, session, files, fail };
}

const okState = (res: BgResponse): PopupStateSnapshot => {
  assert.ok(res.ok, `refused: ${res.ok ? '' : res.error}`);
  return res.state;
};
const names = (st: PopupStateSnapshot) => st.items.map((i) => i.name);
const snapshot = (map: Map<string, any>) => structuredClone(Object.fromEntries(map));

function setup(version: 1 | 2, kind: 'chrome' | 'firefox' = 'firefox') {
  const { server, fetchImpl } = makeServer(version);
  const browser = makeBrowser(kind);
  let ctrl = createBackgroundController(browser.ext, fetchImpl);
  const send = (msg: BgRequest) => ctrl.handleMessage(msg);
  return {
    server,
    ...browser,
    send,
    item: (msg: BgItemRequest) => ctrl.handleItemMessage(msg),
    connect: (password = PASSWORD) =>
      send({ type: 'connect', serverUrl: SERVER, email: server.email, masterPassword: password, stayDuration: '4h' }),
    unlock: (password = PASSWORD) => send({ type: 'unlock', masterPassword: password, stayDuration: '4h' }),
    sync: async () => okState(await send({ type: 'sync' })),
    account: () => browser.local.get('account') as Json | undefined,
    /** The browser closes: the session goes away, the disk stays. */
    restart() {
      browser.session.clear();
      ctrl = createBackgroundController(browser.ext, fetchImpl);
    },
  };
}
type Setup = ReturnType<typeof setup>;

async function openV2(kind: 'chrome' | 'firefox' = 'firefox'): Promise<Setup> {
  const t = setup(2, kind);
  okState(await t.connect());
  assert.deepEqual(names(await t.sync()), ['Saved login']);
  return t;
}

/** The same account as an earlier notchkey saved it, without a note. */
function dropNote(t: Setup): void {
  const { v2: _note, ...rest } = t.account()!;
  t.local.set('account', rest);
  t.files.delete('nk-v2');
}

const CHANGED = /^Your account’s keys on the server have changed\. If you changed them or restored a server backup, sign out/;

function assertStopped(st: PopupStateSnapshot, label: string, text = CHANGED): void {
  const note = st.serverNote as { kind: string; message: string } | null | undefined;
  assert.equal(note?.kind, 'account', `${label}: must say why the sync stopped`);
  assert.match(note!.message, text, label);
  assert.equal(st.screen, 'unlocked', label);
  assert.deepEqual(names(st), ['Saved login'], `${label}: the saved logins stay readable`);
}

function flipped(base64: string): string {
  const bytes = base64ToBytes(base64);
  bytes[bytes.length - 100]! ^= 1;
  return bytesToBase64(bytes);
}

function without(keys: Json, ...at: string[]): Json {
  const copy = structuredClone(keys);
  const last = at.pop()!;
  at.reduce((o, k) => o[k], copy)[last] = null;
  return copy;
}

/** Answers that are not a valid V2 account by themselves. */
const BROKEN: Array<[string, Json | null | undefined]> = [
  ['changed state signature', { ...GOOD, securityState: { ...GOOD.securityState, securityState: flipped(GOOD.securityState.securityState) } }],
  [
    'changed public key signature',
    {
      ...GOOD,
      publicKeyEncryptionKeyPair: {
        ...GOOD.publicKeyEncryptionKeyPair,
        signedPublicKey: flipped(GOOD.publicKeyEncryptionKeyPair.signedPublicKey),
      },
    },
  ],
  ['verifying key of another account', { ...GOOD, signatureKeyPair: OTHER.signatureKeyPair }],
  ['another version than signed', { ...GOOD, securityState: { ...GOOD.securityState, securityVersion: 3 } }],
  ['no signature keys', without(GOOD, 'signatureKeyPair')],
  ['no signing key', without(GOOD, 'signatureKeyPair', 'wrappedSigningKey')],
  ['no security state', without(GOOD, 'securityState')],
  ['no signed public key', without(GOOD, 'publicKeyEncryptionKeyPair', 'signedPublicKey')],
  [
    'V1 private key with V2 parts',
    { ...GOOD, publicKeyEncryptionKeyPair: { ...GOOD.publicKeyEncryptionKeyPair, wrappedPrivateKey: '2.AAAA|AAAA|AAAA' } },
  ],
];

/** The good answer with another value where the wrapped signing key belongs. */
const withSigningKey = (wrappedSigningKey: string, keys: Json = GOOD): Json => ({
  ...keys,
  signatureKeyPair: { ...keys.signatureKeyPair, wrappedSigningKey },
});
const wrapped = (next: Array<[CborValue, CborValue | undefined]>, seed = 7) =>
  wrapWithUserKey(signingKeyBytes(seed, next), RAW.v2);

function changedPart(part: 0 | 1 | 2): string {
  const parts = cborDecode(base64ToBytes(GOOD.signatureKeyPair.wrappedSigningKey.slice(2))) as CborValue[];
  const bytes = (part === 1 ? (parts[1] as Map<CborValue, CborValue>).get(5) : parts[part]) as Uint8Array;
  bytes[bytes.length >> 1]! ^= 1;
  return `7.${bytesToBase64(cborEncode(parts))}`;
}

/** Both signatures are valid in all of these, but the signing key wasn't wrapped by the user or isn't the right one. */
const SERVER_KEY = makeV2UserKey();
const SERVER_MADE = await signedAccountKeys({ userKey: SERVER_KEY, seed: 9 });
const NOT_THE_USERS: Array<[string, Json]> = [
  ['a whole set made by the server', SERVER_MADE],
  [
    'a set made by the server, naming the id of the user key',
    await signedAccountKeys({ userKey: makeV2UserKey(parseV2Key(RAW.v2).kid), seed: 9 }),
  ],
  ['a set made by the server, with the real wrapped signing key', withSigningKey(GOOD.signatureKeyPair.wrappedSigningKey, SERVER_MADE)],
  ['a wrapped signing key from another account', withSigningKey(await wrapWithUserKey(signingKeyBytes(7), SERVER_KEY))],
  ['an earlier signing key of the same account', withSigningKey(OTHER.signatureKeyPair.wrappedSigningKey)],
  ['the private key in its place', withSigningKey(await wrapWithUserKey(randomBytes(1218), RAW.v2, 284))],
  ['a text in its place', withSigningKey(LOGINS.v2[0]!.name)],
  ['the right bytes, wrapped as something else', withSigningKey(await wrapWithUserKey(signingKeyBytes(7), RAW.v2, 284))],
  ['one changed byte in the header', withSigningKey(changedPart(0))],
  ['one changed byte in the nonce', withSigningKey(changedPart(1))],
  ['one changed byte in the encrypted part', withSigningKey(changedPart(2))],
  ['not Base64', withSigningKey('7.not base64!')],
  ['nothing after the 7.', withSigningKey('7.')],
  ['not a COSE key', withSigningKey(await wrapWithUserKey(cborEncode([1, 7]), RAW.v2))],
  ['another key type', withSigningKey(await wrapped([[1, 1]]))],
  ['another algorithm', withSigningKey(await wrapped([[3, -49]]))],
  ['a key that may only verify', withSigningKey(await wrapped([[4, [2]]]))],
  ['a key without operations', withSigningKey(await wrapped([[4, undefined]]))],
  ['another key id', withSigningKey(await wrapped([[2, new Uint8Array(16).fill(8)]]))],
  ['no key id', withSigningKey(await wrapped([[2, undefined]]))],
  ['another secret with the right public key', withSigningKey(await wrapped([[-2, new Uint8Array(32).fill(8)]]))],
  ['another public key with the right secret', withSigningKey(await wrapped([[-1, new Uint8Array(1312)]]))],
  ['a secret that is too short', withSigningKey(await wrapped([[-2, new Uint8Array(31).fill(7)]]))],
  ['no secret', withSigningKey(await wrapped([[-2, undefined]]))],
];

/** Valid answers, but for a weaker or another account. */
const DOWNGRADES: Array<[string, Json | null | undefined]> = [
  ['V1', V1_KEYS],
  ['no account keys', null],
  ['account keys left out', undefined],
  ['another verifying key', OTHER],
];

// --- Tests ----------------------------------------------------------------------------------

describe('V2 account: sign-in', () => {
  it('opens a real account made with the official web vault, and remembers its key and version', async () => {
    const t = setup(2);
    Object.assign(t.server, { email: OFFICIAL.email, key: OFFICIAL.key, keys: OFFICIAL.accountKeys, ciphers: [] });
    const st = okState(await t.connect(OFFICIAL.masterPassword));
    assert.equal(st.serverNote ?? null, null);
    assert.deepEqual(t.account()!.v2, {
      verifyingKey: OFFICIAL.accountKeys.signatureKeyPair.verifyingKey,
      securityVersion: 2,
    });
    assert.equal((await t.sync()).screen, 'unlocked');
  });

  it('refuses every broken or downgraded answer and saves nothing', async () => {
    for (const [label, keys] of [...BROKEN, ...DOWNGRADES.slice(0, 3)]) {
      const t = setup(2);
      t.server.keys = keys;
      const res = await t.connect();
      assert.equal(res.ok, false, label);
      assert.match(res.ok ? '' : res.error, /Sign-in stopped.*safety check/, label);
      assert.equal(t.account(), undefined, `${label}: nothing saved`);
      assert.equal(t.session.get('userKeyB64'), undefined, `${label}: not open`);
    }
  });

  it('refuses a signing key that the user didn’t wrap, or that is not the right one, at the first connection', async () => {
    for (const [label, keys] of NOT_THE_USERS) {
      const t = setup(2);
      t.server.keys = keys;
      const res = await t.connect();
      assert.equal(res.ok, false, label);
      assert.match(res.ok ? '' : res.error, /Sign-in stopped.*safety check/, label);
      assert.equal(t.account(), undefined, `${label}: nothing saved`);
      assert.equal(t.session.get('userKeyB64'), undefined, `${label}: not open`);
    }
  });

  it('refuses the private key of the real account in place of its signing key', async () => {
    const t = setup(2);
    const keys = withSigningKey(OFFICIAL.accountKeys.publicKeyEncryptionKeyPair.wrappedPrivateKey, OFFICIAL.accountKeys);
    Object.assign(t.server, { email: OFFICIAL.email, key: OFFICIAL.key, keys, ciphers: [] });
    const res = await t.connect(OFFICIAL.masterPassword);
    assert.match(res.ok ? '' : res.error, /Sign-in stopped.*safety check/);
    assert.equal(t.account(), undefined);
  });

  it('refuses V2 parts on an account with a V1 key', async () => {
    const t = setup(1);
    t.server.keys = GOOD;
    const res = await t.connect();
    assert.equal(res.ok, false);
    assert.equal(t.account(), undefined);
  });
});

describe('V2 account: sync', () => {
  it('keeps the saved vault for every broken or downgraded answer, and works again after a good one', async () => {
    const t = await openV2();
    const before = snapshot(t.local);
    t.server.ciphers = LOGINS.v2Next;
    for (const [label, keys] of [...BROKEN, ...DOWNGRADES]) {
      t.server.keys = keys;
      const st = await t.sync();
      const downgrade = DOWNGRADES.some(([l]) => l === label);
      const text = downgrade ? CHANGED : /safety check, so they weren’t used/;
      assertStopped(st, label, text);
      assert.deepEqual(snapshot(t.local), before, `${label}: nothing on disk may change`);
      const copy = await t.item({ type: 'copyItemValue', itemId: 'login-1', target: { kind: 'password' } });
      assert.equal((copy as Json).value, 'password of Saved login', `${label}: still usable`);
    }
    t.server.keys = GOOD;
    const st = await t.sync();
    assert.deepEqual(names(st), ['Later login']);
    assert.equal(st.serverNote ?? null, null);
  });

  it('accepts a higher version, and then refuses the lower one', async () => {
    const t = await openV2();
    t.server.keys = NEWER;
    assert.equal((await t.sync()).serverNote ?? null, null);
    assert.equal(t.account()!.v2.securityVersion, 3);
    t.server.keys = GOOD;
    t.server.ciphers = LOGINS.v2Next;
    assertStopped(await t.sync(), 'lower version');
    assert.equal(t.account()!.v2.securityVersion, 3);
  });

  it('remembers an account saved before this check at the next good sync, not at a bad one', async () => {
    const t = await openV2();
    dropNote(t);
    t.restart();
    t.server.keys = V1_KEYS;
    assertStopped(okState(await t.unlock()), 'V1 without a note');
    assert.equal(t.account()!.v2, undefined);
    t.server.keys = GOOD;
    assert.equal((await t.sync()).serverNote ?? null, null);
    assert.equal(t.account()!.v2.verifyingKey, GOOD.signatureKeyPair.verifyingKey);
    t.server.keys = OTHER;
    assertStopped(await t.sync(), 'another key after the note');
  });

  it('refuses a signing key that isn’t the user’s at the first sync of an account saved before this check', async () => {
    for (const kind of ['chrome', 'firefox'] as const) {
      const t = await openV2(kind);
      dropNote(t);
      const before = snapshot(t.local);
      t.server.ciphers = LOGINS.v2Next;
      for (const [label, keys] of NOT_THE_USERS) {
        t.server.keys = keys;
        assertStopped(await t.sync(), label, /safety check/);
        assert.deepEqual(snapshot(t.local), before, `${label}: nothing on disk may change`);
        assert.equal(t.files.has('nk-v2'), false, `${label}: no second copy`);
      }
      t.server.keys = GOOD;
      assert.deepEqual(names(await t.sync()), ['Later login']);
      assert.equal(t.account()!.v2.verifyingKey, GOOD.signatureKeyPair.verifyingKey);
    }
  });

  it('says that the keys changed when the user key was replaced elsewhere', async () => {
    const newKey = makeV2UserKey();
    const key = await encryptV1(newKey, await stretchedFor(PASSWORD));
    for (const seed of [7, 9]) {
      const t = await openV2('chrome');
      const before = snapshot(t.local);
      Object.assign(t.server, { key, keys: await signedAccountKeys({ userKey: newKey, seed }), ciphers: LOGINS.v2Next });
      assertStopped(await t.sync(), `signing key ${seed}`);
      assert.deepEqual(snapshot(t.local), before, 'nothing on disk may change');
    }
  });

  it('goes on after a new master password elsewhere, which keeps the user key', async () => {
    const t = await openV2();
    Object.assign(t.server, { key: WRAPPED.v2New, ciphers: LOGINS.v2Next });
    const st = await t.sync();
    assert.equal(st.serverNote ?? null, null);
    assert.equal(st.keyRotationWarning, true);
    assert.deepEqual(names(st), ['Later login']);
    assert.equal(t.account()!.wrappedUserKey, WRAPPED.v2);
  });

  it('names a failed check, not a change, for a server’s own signing key next to the old user key', async () => {
    const t = await openV2();
    for (const key of [WRAPPED.v2, undefined, null, 5]) {
      Object.assign(t.server, { key, keys: SERVER_MADE });
      assertStopped(await t.sync(), String(key), /safety check/);
    }
  });

  it('never keeps the opened signing key', async () => {
    const t = await openV2('chrome');
    dropNote(t);
    okState(await t.send({ type: 'sync' }));
    t.restart();
    t.server.refreshWorks = false;
    const st = okState(await t.unlock());
    const kept = JSON.stringify([snapshot(t.local), snapshot(t.session), [...t.files], st]);
    const seed = new Uint8Array(33).fill(7);
    assert.ok(!kept.includes(bytesToBase64(seed).slice(4, 40)));
    assert.ok(!kept.includes(GOOD.signatureKeyPair.wrappedSigningKey.slice(100, 160)), 'nor the wrapped one');
  });

  it('stays locked and writes nothing when the vault locks during the check', async () => {
    for (const keys of [GOOD, V1_KEYS]) {
      for (const wait of [true, false]) {
        const t = await openV2();
        t.server.keys = keys;
        t.server.ciphers = LOGINS.v2Next;
        const cache = structuredClone(t.local.get('syncCache'));
        const account = structuredClone(t.account());
        let locked: Promise<BgResponse> | undefined;
        t.server.onSync = async () => {
          locked = t.send({ type: 'lock' });
          if (wait) await locked;
        };
        const st = await t.sync();
        await locked;
        assert.equal(st.screen, 'locked');
        assert.deepEqual(st.items, []);
        assert.deepEqual(t.local.get('syncCache'), cache);
        assert.deepEqual(t.account(), account);
        assert.equal(t.session.get('userKeyB64'), undefined);
        assert.equal(t.session.get('serverNote'), undefined);
      }
    }
  });
});

describe('V2 account: unlock', () => {
  it('refuses a downgrade found by the sync after unlocking', async () => {
    for (const [label, keys] of DOWNGRADES) {
      const t = await openV2();
      const { account, syncCache } = snapshot(t.local);
      t.restart();
      t.server.keys = keys;
      t.server.ciphers = LOGINS.v2Next;
      assertStopped(okState(await t.unlock()), label);
      assert.deepEqual(t.account()!.v2, account.v2, label);
      assert.deepEqual(t.local.get('syncCache'), syncCache, label);
    }
  });

  it('opens the saved vault, and takes nothing, when a new sign-in gives a downgraded account', async () => {
    const cases: Array<[string, string, Json | null | undefined]> = [
      ['V1 key and V1 parts', WRAPPED.v1, V1_KEYS],
      ['V1 key and V2 parts', WRAPPED.v1, GOOD],
      ...DOWNGRADES.map(([label, keys]) => [label, WRAPPED.v2, keys] as [string, string, typeof keys]),
    ];
    for (const [label, key, keys] of cases) {
      for (const noted of [true, false]) {
        if (!noted && keys === OTHER) continue; // Nothing to compare it with yet
        const t = await openV2();
        if (!noted) dropNote(t);
        const { account, syncCache } = snapshot(t.local);
        t.restart();
        Object.assign(t.server, { refreshWorks: false, key, keys, ciphers: LOGINS.v2Next, syncs: 0 });
        assertStopped(okState(await t.unlock()), label, /keys on the server have changed|safety check/);
        assert.equal(t.account()!.wrappedUserKey, account.wrappedUserKey, label);
        assert.deepEqual(t.account()!.v2, account.v2, label);
        assert.deepEqual(t.local.get('syncCache'), syncCache, label);
        assert.equal(t.server.syncs, 0, `${label}: no sync with that sign-in`);
      }
    }
  });

  it('opens the saved vault, and takes nothing, when a new sign-in gives a signing key that isn’t the user’s', async () => {
    for (const [label, keys] of NOT_THE_USERS.slice(0, 4)) {
      const t = await openV2();
      dropNote(t);
      const { account, syncCache } = snapshot(t.local);
      t.restart();
      Object.assign(t.server, { refreshWorks: false, keys, ciphers: LOGINS.v2Next, syncs: 0 });
      assertStopped(okState(await t.unlock()), label, /safety check/);
      assert.equal(t.account()!.v2, undefined, label);
      assert.equal(t.account()!.wrappedUserKey, account.wrappedUserKey, label);
      assert.deepEqual(t.local.get('syncCache'), syncCache, label);
      assert.equal(t.server.syncs, 0, `${label}: no sync with that sign-in`);
    }
  });

  it('refuses a new password that comes with a downgraded account; the old one still opens the vault', async () => {
    for (const noted of [true, false]) {
      const t = await openV2();
      if (!noted) dropNote(t);
      const account = structuredClone(t.account());
      t.restart();
      Object.assign(t.server, { key: WRAPPED.v1New, keys: V1_KEYS });
      const res = await t.unlock(NEW_PASSWORD);
      assert.equal(res.ok, false);
      assert.match(res.ok ? '' : res.error, /old master password/);
      assert.deepEqual(t.account(), account);
      assert.equal(t.session.get('userKeyB64'), undefined);
      Object.assign(t.server, { key: WRAPPED.v2New, keys: BROKEN[0]![1] });
      const broken = await t.unlock(NEW_PASSWORD);
      assert.match(broken.ok ? '' : broken.error, /safety check.*old master password/);
      assert.deepEqual(t.account(), account);
      t.server.keys = V1_KEYS;
      assertStopped(okState(await t.unlock()), 'old password');
    }
  });

  it('says how to go on when the vault stays shut after a refused sign-in', async () => {
    const changed = 'If you changed the keys or restored a server backup, choose “Use another account or server” and connect again. If not, check what changed there, or ask whoever runs it.';
    const refused = async (t: Setup, password?: string) => {
      const before = snapshot(t.local);
      const res = await t.unlock(password);
      assert.equal(t.session.get('userKeyB64'), undefined);
      assert.deepEqual(snapshot(t.local), before);
      return res.ok ? 'opened' : res.error;
    };
    let t = await openV2();
    t.restart();
    Object.assign(t.server, { key: WRAPPED.v1New, keys: V1_KEYS });
    assert.equal(
      await refused(t, NEW_PASSWORD),
      `The server accepted that password, but your account’s keys there have changed. Your saved vault still opens with your old master password. ${changed}`,
    );

    // The right password, but the account was disabled: this vault doesn't open, so the text must not say so
    t = await openV2();
    t.restart();
    t.local.set('lockReason', { kind: 'disabled', at: Date.now() });
    t.server.keys = OTHER;
    assert.equal(
      await refused(t),
      `Your account’s keys on the server have changed. ${changed.replace('the keys', 'them')}`,
    );
    t.server.keys = BROKEN[0]![1];
    const notValid = 'The server’s keys for your account didn’t pass a safety check, so they weren’t used. Check the server for problems, or ask whoever runs it.';
    assert.equal(await refused(t), notValid);

    t = await openV2('chrome');
    dropNote(t);
    t.files.set('nk-v2', 'damaged');
    t.restart();
    Object.assign(t.server, { key: WRAPPED.v2New, keys: GOOD });
    assert.equal(
      await refused(t, NEW_PASSWORD),
      'notchkey can’t read a file it needs to check the server’s keys. Restart your browser, then try again. If that doesn’t help and the server seems fine, sign out and connect again. Your saved vault still opens with your old master password.',
    );
    t.server.keys = BROKEN[0]![1];
    assert.equal(await refused(t, NEW_PASSWORD), `${notValid} Your saved vault still opens with your old master password.`);
  });

  it('takes a new password with the same account', async () => {
    const t = await openV2();
    t.restart();
    Object.assign(t.server, { key: WRAPPED.v2New, ciphers: LOGINS.v2Next });
    const st = okState(await t.unlock(NEW_PASSWORD));
    assert.deepEqual(names(st), ['Later login']);
    assert.equal(st.serverNote ?? null, null);
    assert.equal(t.account()!.wrappedUserKey, WRAPPED.v2New);
  });
});

describe('Known limit, see SECURITY.md', () => {
  it('an old copy of the account is not noticed after signing out and connecting again', async () => {
    const old: Array<[string, Json]> = [
      ['from before it became V2', { key: WRAPPED.v1, keys: V1_KEYS, ciphers: LOGINS.v1 }],
      ['with a lower version', { keys: GOOD }],
    ];
    for (const [label, answer] of old) {
      const t = await openV2();
      t.server.keys = NEWER;
      await t.sync();
      Object.assign(t.server, answer);
      assertStopped(await t.sync(), label);
      assert.ok((await t.send({ type: 'signOut' })).ok);
      okState(await t.connect());
      assert.equal((await t.sync()).serverNote ?? null, null, label);
    }
  });
});

describe('V1 account', () => {
  it('notices nothing', async () => {
    for (const kind of ['chrome', 'firefox'] as const) {
      for (const keys of [V1_KEYS, null, undefined]) {
        const t = setup(1, kind);
        t.server.keys = keys;
        okState(await t.connect());
        const fields = Object.keys(t.account()!).sort();
        for (const st of [await t.sync(), (t.restart(), okState(await t.unlock())), await t.sync()]) {
          assert.deepEqual(names(st), ['Saved login']);
          assert.equal(st.serverNote ?? null, null);
          assert.equal(st.keyRotationWarning, false);
        }
        assert.deepEqual(Object.keys(t.account()!).sort(), fields);
        assert.equal('v2' in t.account()!, false);
        assert.equal(t.files.has('nk-v2'), false);
      }
    }
  });

  it('keeps its readable vault when it becomes V2 elsewhere, and moves over at the next sign-in', async () => {
    const t = setup(1);
    okState(await t.connect());
    await t.sync();
    Object.assign(t.server, { key: WRAPPED.v2, keys: GOOD, ciphers: LOGINS.v2Next });
    assertStopped(await t.sync(), 'V2 answer for a V1 key');
    t.restart();
    t.server.refreshWorks = false;
    const st = okState(await t.unlock());
    assert.deepEqual(names(st), ['Later login']);
    assert.equal(st.serverNote ?? null, null);
    assert.equal(t.account()!.v2.securityVersion, 2);
  });
});

describe('V2 note on this computer', () => {
  it('survives a restart, also offline', async () => {
    const t = await openV2();
    t.restart();
    okState(await t.unlock());
    t.restart();
    t.server.keys = OTHER;
    assertStopped(okState(await t.unlock()), 'after restarts');
  });

  it('on a full disk, takes neither the note nor the new vault', async () => {
    const t = await openV2();
    dropNote(t);
    t.server.ciphers = LOGINS.v2Next;
    t.fail.localSet = true;
    const st = await t.sync();
    assert.deepEqual(names(st), ['Saved login']);
    assert.match((st.serverNote as Json).message, /couldn’t save/);
    assert.equal(t.account()!.v2, undefined);
    t.fail.localSet = false;
    assert.deepEqual(names(await t.sync()), ['Later login']);
    assert.equal(t.account()!.v2.securityVersion, 2);
  });

  it('comes back when Chrome loses its last writes', async () => {
    const t = await openV2('chrome');
    dropNote(t);
    const old = snapshot(t.local);
    await t.sync();
    t.server.keys = NEWER;
    await t.sync();
    t.local.clear();
    for (const [k, v] of Object.entries(old)) t.local.set(k, v);
    t.restart();
    for (const keys of [OTHER, GOOD, V1_KEYS]) {
      t.server.keys = keys;
      assertStopped(okState(await t.unlock()), 'after the loss');
      await t.send({ type: 'lock' });
    }
    t.server.keys = NEWER;
    assert.equal(okState(await t.unlock()).serverNote ?? null, null);
    assert.equal(t.account()!.v2.securityVersion, 3);
  });

  it('is not trusted anew while its second copy in Chrome can’t be written or read', async () => {
    const t = await openV2('chrome');
    dropNote(t);
    t.server.ciphers = LOGINS.v2Next;
    t.fail.opfsWrite = 'nk-v2';
    let st = await t.sync();
    assert.deepEqual(names(st), ['Saved login']);
    assert.match((st.serverNote as Json).message, /couldn’t save/);
    assert.equal(t.account()!.v2, undefined);

    t.fail.opfsWrite = '';
    t.files.set('nk-v2', 'damaged');
    t.restart();
    st = okState(await t.unlock());
    assert.deepEqual(names(st), ['Saved login']);
    assertStopped(st, 'unreadable second copy', /^notchkey can’t read a file it needs to check the server’s keys/);
    assert.equal(t.account()!.v2, undefined);
  });

  it('is erased by signing out; connecting again accepts a real key change', async () => {
    for (const kind of ['chrome', 'firefox'] as const) {
      const t = await openV2(kind);
      t.server.keys = NEWER;
      await t.sync();
      if (kind === 'chrome') {
        assert.ok(t.files.has('nk-v2'), 'second copy');
        // Chrome leaves these after a crash in the middle of a write
        for (const name of ['nk-v2.crswap', 'nk-v2.1.crswap', 'nk-backup.json.crswap']) t.files.set(name, t.files.get('nk-v2')!);
      }
      const res = await t.send({ type: 'signOut' });
      assert.ok(res.ok);
      const left = JSON.stringify([snapshot(t.local), snapshot(t.session), [...t.files]]);
      assert.ok(!left.includes(GOOD.signatureKeyPair.verifyingKey.slice(40, 90)), `${kind}: erased`);
      assert.deepEqual([...t.files.keys()].filter((name) => /^nk-(v2|backup)/.test(name)), []);
      t.server.keys = OTHER;
      okState(await t.connect());
      assert.equal((await t.sync()).serverNote ?? null, null);
      assert.equal(t.account()!.v2.verifyingKey, OTHER.signatureKeyPair.verifyingKey);
    }
  });
});

const copyOf = (t: Setup): Json => JSON.parse(t.files.get('nk-v2')!);
const noteMessage = (st: PopupStateSnapshot) => (st.serverNote as Json | null)?.message ?? '';

describe('Second copy of the V2 note in Chrome', () => {
  it('is there right after the first sign-in, and guards the account if Chrome loses the note', async () => {
    const t = setup(2, 'chrome');
    okState(await t.connect());
    const { deviceId, v2 } = t.account()!;
    assert.deepEqual(copyOf(t), { deviceId, ...v2 });
    await t.sync();

    const { v2: _lost, ...rest } = t.account()!;
    t.local.set('account', rest);
    t.server.ciphers = LOGINS.v2Next;
    for (const [label, keys] of DOWNGRADES) {
      t.server.keys = keys;
      t.restart();
      assertStopped(okState(await t.unlock()), label);
    }
    t.server.keys = OTHER;
    t.files.set('nk-v2', '{');
    t.restart();
    assert.match(noteMessage(okState(await t.unlock())), /can’t read a file it needs/);
    assert.equal(t.account()!.v2, undefined);
  });

  const NO_COPY: Array<[string, (t: Setup) => void]> = [
    ['no OPFS', (t) => { t.fail.opfs = true; }],
    ['OPFS doesn’t answer', (t) => { t.fail.opfs = 'hangs'; }],
    ['no room for the file', (t) => { t.fail.opfsWrite = 'nk-v2'; }],
    ['a damaged file in the way', (t) => { t.files.set('nk-v2', 'damaged'); t.fail.opfsWrite = 'nk-v2'; }],
    [
      'a file of an earlier sign-in in the way',
      (t) => {
        const { verifyingKey } = OTHER.signatureKeyPair;
        t.files.set('nk-v2', JSON.stringify({ deviceId: 'earlier', verifyingKey, securityVersion: 9 }));
        t.fail.opfsWrite = 'nk-v2';
      },
    ],
  ];
  for (const [label, spoil] of NO_COPY) {
    it(`is not needed to sign in and go on: ${label}`, async () => {
      const t = setup(2, 'chrome');
      spoil(t);
      const fine = (st: PopupStateSnapshot, login: string) => {
        assert.equal(st.serverNote ?? null, null);
        assert.deepEqual(names(st), [login]);
      };
      okState(await t.connect());
      assert.equal(t.account()!.v2.securityVersion, 2);
      fine(await t.sync(), 'Saved login');
      await t.send({ type: 'lock' });
      fine(okState(await t.unlock()), 'Saved login');
      t.restart();
      fine(okState(await t.unlock()), 'Saved login');
      for (const [name, keys] of DOWNGRADES) {
        t.server.keys = keys;
        assertStopped(await t.sync(), name);
      }
      Object.assign(t.server, { keys: NEWER, ciphers: LOGINS.v2Next });
      fine(await t.sync(), 'Later login');
      assert.equal(t.account()!.v2.securityVersion, 3);

      // Works again after a restart of the browser: the next sync writes the copy
      Object.assign(t.fail, { opfs: false, opfsWrite: '' });
      t.restart();
      fine(okState(await t.unlock()), 'Later login');
      assert.deepEqual(copyOf(t), { deviceId: t.account()!.deviceId, ...t.account()!.v2 });
    });
  }

  it('or not, a sign-in on a full disk saves nothing and says so', async () => {
    const t = setup(2, 'chrome');
    Object.assign(t.fail, { opfsWrite: 'nk-v2', localSet: true });
    const res = await t.connect();
    assert.match(res.ok ? '' : res.error, /couldn’t save.*disk space/);
    assert.equal(t.account(), undefined);
    assert.equal(t.session.get('userKeyB64'), undefined);
    assert.equal(t.files.has('nk-v2'), false, 'no empty file stays behind');
  });

  it('is written again by a sync when it is missing, behind, empty or damaged', async () => {
    const t = await openV2('chrome');
    t.server.keys = NEWER;
    await t.sync();
    const good = t.files.get('nk-v2')!;
    const behind = JSON.stringify({ ...JSON.parse(good), securityVersion: 2 });
    for (const text of [undefined, behind, '', '{', JSON.stringify({ ...JSON.parse(good), deviceId: 'another sign-in' })]) {
      if (text === undefined) t.files.delete('nk-v2');
      else t.files.set('nk-v2', text);
      assert.equal((await t.sync()).serverNote ?? null, null, text);
      assert.equal(t.files.get('nk-v2'), good, text);
    }
  });

  it('that names another key than the note stops the sync', async () => {
    const t = await openV2('chrome');
    const good = copyOf(t);
    t.server.ciphers = LOGINS.v2Next;
    for (const securityVersion of [1, 2, 3]) {
      const other = JSON.stringify({ ...good, verifyingKey: OTHER.signatureKeyPair.verifyingKey, securityVersion });
      t.files.set('nk-v2', other);
      for (const keys of [GOOD, OTHER]) {
        t.server.keys = keys;
        assertStopped(await t.sync(), `version ${securityVersion}`);
        assert.equal(t.files.get('nk-v2'), other);
      }
    }
  });

  it('that can’t be read or written doesn’t stop an account with a note, but the note still counts', async () => {
    for (const broken of ['no OPFS', 'read fails', 'damaged, and no room'] as const) {
      const t = await openV2('chrome');
      if (broken === 'no OPFS') t.fail.opfs = true;
      if (broken === 'read fails') t.fail.opfsRead = 'nk-v2';
      if (broken === 'damaged, and no room') {
        t.files.set('nk-v2', 'damaged');
        t.fail.opfsWrite = 'nk-v2';
      }
      for (const [label, keys] of DOWNGRADES) {
        t.server.keys = keys;
        assertStopped(await t.sync(), `${broken}: ${label}`);
      }
      Object.assign(t.server, { keys: GOOD, ciphers: LOGINS.v2Next });
      let st = await t.sync();
      assert.equal(st.serverNote ?? null, null, broken);
      assert.deepEqual(names(st), ['Later login'], broken);
      t.server.keys = NEWER;
      st = await t.sync();
      assert.equal(st.serverNote ?? null, null, broken);
      assert.equal(t.account()!.v2.securityVersion, 3, broken);
    }
  });

  it('that is there but can’t be read stops an account without a note, whatever the server says', async () => {
    const cases: Array<[string, (t: Setup) => void]> = [
      ['no OPFS', (t) => { t.fail.opfs = true; }],
      ['read fails', (t) => { t.fail.opfsRead = 'nk-v2'; }],
      ['empty', (t) => { t.files.set('nk-v2', ''); }],
      ...['{', 'null', '[]', '{}'].map((text) => [text, (t: Setup) => { t.files.set('nk-v2', text); }] as [string, (t: Setup) => void]),
      ...[0, -1, 1.5, '2', null, 2 ** 53].map(
        (securityVersion) => [
          `version ${securityVersion}`,
          (t: Setup) => { t.files.set('nk-v2', JSON.stringify({ ...copyOf(t), securityVersion })); },
        ] as [string, (t: Setup) => void],
      ),
    ];
    for (const [label, spoil] of cases) {
      const t = await openV2('chrome');
      const { v2: _lost, ...rest } = t.account()!;
      t.local.set('account', rest);
      spoil(t);
      t.server.ciphers = LOGINS.v2Next;
      for (const keys of [GOOD, V1_KEYS]) {
        t.server.keys = keys;
        const st = await t.sync();
        assert.match(noteMessage(st), /can’t read a file it needs/, label);
        assert.deepEqual(names(st), ['Saved login'], label);
      }
      // A new password with a V1 key: only the saved vault and the file can tell
      Object.assign(t.server, { key: WRAPPED.v1New, keys: V1_KEYS });
      t.restart();
      const res = await t.unlock(NEW_PASSWORD);
      assert.match(res.ok ? '' : res.error, /can’t read a file it needs.*old master password/, label);
      assert.equal(t.account()!.wrappedUserKey, WRAPPED.v2, label);
    }
  });

  it('that is damaged is a sign of V2 by itself, without a saved vault', async () => {
    const t = setup(2, 'chrome');
    okState(await t.connect());
    const { v2: _lost, ...rest } = t.account()!;
    t.local.set('account', rest);
    t.files.set('nk-v2', '{');
    Object.assign(t.server, { key: WRAPPED.v1New, keys: V1_KEYS });
    t.restart();
    const res = await t.unlock(NEW_PASSWORD);
    assert.match(res.ok ? '' : res.error, /can’t read a file it needs/);
    assert.equal(t.account()!.wrappedUserKey, WRAPPED.v2);
  });

  it('is nothing a V1 account ever hears about', async () => {
    const t = setup(1, 'chrome');
    okState(await t.connect());
    await t.sync();
    for (const spoil of [() => { t.fail.opfs = true; }, () => { t.fail.opfs = false; t.files.set('nk-v2', ''); }]) {
      spoil();
      assert.equal((await t.sync()).serverNote ?? null, null);
      t.restart();
      t.server.refreshWorks = false;
      assert.equal(okState(await t.unlock()).serverNote ?? null, null);
      Object.assign(t.server, { key: WRAPPED.v1New, refreshWorks: true });
      t.restart();
      assert.equal(okState(await t.unlock(NEW_PASSWORD)).serverNote ?? null, null);
      t.server.key = WRAPPED.v1;
      t.restart();
      okState(await t.unlock());
    }
  });
});

describe('V2 account: a new sign-in at unlock', () => {
  it('saves the note and its copy together with the new key, even if the sync after it fails', async () => {
    for (const kind of ['chrome', 'firefox'] as const) {
      for (const noted of [true, false]) {
        const t = await openV2(kind);
        if (!noted) dropNote(t);
        t.restart();
        Object.assign(t.server, { key: WRAPPED.v2New, keys: NEWER, syncKeys: V1_KEYS });
        okState(await t.unlock(NEW_PASSWORD));
        const { wrappedUserKey, v2, deviceId } = t.account()!;
        assert.equal(wrappedUserKey, WRAPPED.v2New);
        assert.equal(v2?.securityVersion, 3, `${kind}, ${noted}`);
        if (kind === 'chrome') assert.deepEqual(copyOf(t), { deviceId, ...v2 });
      }
    }
  });

  it('is checked against the account as it is on disk when it is saved', async () => {
    const t = await openV2('chrome');
    const known = t.account()!.v2;
    dropNote(t);
    t.restart();
    Object.assign(t.server, { key: WRAPPED.v2New, keys: OTHER });
    // The note arrives while the server answers
    t.server.onToken = async () => {
      t.local.set('account', { ...t.account()!, v2: known });
    };
    const res = await t.unlock(NEW_PASSWORD);
    assert.match(res.ok ? '' : res.error, /account’s keys .*have changed/);
    assert.equal(t.account()!.wrappedUserKey, WRAPPED.v2);
    assert.deepEqual(t.account()!.v2, known);
  });

  it('that is refused keeps its safety note when the disk is full too', async () => {
    for (const [label, keys] of [...DOWNGRADES, BROKEN[0]!]) {
      const t = await openV2();
      const before = snapshot(t.local);
      t.restart();
      Object.assign(t.server, { refreshWorks: false, keys, ciphers: LOGINS.v2Next });
      t.fail.localSet = true;
      assertStopped(okState(await t.unlock()), label, /account’s keys on the server have changed|safety check/);
      assert.deepEqual(snapshot(t.local), before, label);
    }
  });

  it('is not used when the first copy of its note can’t be written', async () => {
    const t = await openV2('chrome');
    dropNote(t);
    t.fail.opfsWrite = 'nk-v2';
    Object.assign(t.server, { key: WRAPPED.v2New, ciphers: LOGINS.v2Next });
    t.restart();
    const res = await t.unlock(NEW_PASSWORD);
    assert.match(res.ok ? '' : res.error, /couldn’t save.*old master password/);
    assert.equal(t.account()!.wrappedUserKey, WRAPPED.v2);
    assert.equal(t.session.get('userKeyB64'), undefined);
    t.server.refreshWorks = false;
    t.server.key = WRAPPED.v2;
    const st = okState(await t.unlock());
    assert.deepEqual(names(st), ['Saved login']);
    assert.match(noteMessage(st), /couldn’t save/);
    t.fail.opfsWrite = '';
    assert.equal(t.account()!.v2, undefined);
  });
});

it('the official account’s user key really is V2, but its wrapped size says nothing', async () => {
  const stretched = await stretchedFor(OFFICIAL.masterPassword, OFFICIAL.email);
  assert.equal((await unwrapUserKey(OFFICIAL.key, stretched)).version, 2);
  const size = (wrapped: string) => base64ToBytes(wrapped.split('|')[1]!).length;
  assert.deepEqual([size(OFFICIAL.key), size(WRAPPED.v2), size(WRAPPED.v1)], [80, 80, 80]);
});
