import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createBackgroundController } from '../src/background/controller.js';
import { base64ToBytes, bytesToBase64, randomBytes, utf8ToBytes } from '../src/crypto/bytes.js';
import { encryptV1 } from '../src/crypto/enc-v1.js';
import { deriveMasterKey, stretchMasterKey } from '../src/crypto/kdf.js';
import { unwrapUserKey } from '../src/crypto/vault.js';
import { cborEncode, encryptV2Text, type CborValue } from '../src/crypto/cose.js';
import type { WebExtApi } from '../src/platform/ext.js';
import type { BgItemRequest, BgRequest, BgResponse, PopupStateSnapshot } from '../src/types/messages.js';
import { signedAccountKeys } from './v2-account-keys.js';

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

function v2UserKey(): Uint8Array {
  const body = cborEncode(
    new Map<CborValue, CborValue>([[1, 4], [2, randomBytes(16)], [3, -70010], [4, [3, 4]], [-1, randomBytes(32)]]),
  );
  const pad = 69 - body.length;
  const out = new Uint8Array(69).fill(pad);
  out.set(body);
  return out;
}

const RAW = { v1: randomBytes(64), v2: v2UserKey() };
const WRAPPED = {
  v1: await encryptV1(RAW.v1, await stretchedFor(PASSWORD)),
  v2: await encryptV1(RAW.v2, await stretchedFor(PASSWORD)),
  v1New: await encryptV1(RAW.v1, await stretchedFor(NEW_PASSWORD)),
  v2New: await encryptV1(RAW.v2, await stretchedFor(NEW_PASSWORD)),
};
const GOOD = signedAccountKeys();
const NEWER = signedAccountKeys({ version: 3 });
const OTHER = signedAccountKeys({ seed: 9 });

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
  const fail = { localSet: false, opfsWrite: '', opfsRead: '' };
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
    async removeEntry(name: string) {
      if (!files.delete(name)) throw notFound();
    },
  };
  Object.defineProperty(globalThis, 'navigator', {
    configurable: true,
    value: kind === 'chrome' ? { storage: { getDirectory: async () => root } } : {},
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

function assertStopped(st: PopupStateSnapshot, label: string, text = /don’t match the ones saved here/): void {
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
      const text = downgrade ? /don’t match the ones saved here/ : /safety check/;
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
        assertStopped(okState(await t.unlock()), label, /don’t match|safety check/);
        assert.equal(t.account()!.wrappedUserKey, account.wrappedUserKey, label);
        assert.deepEqual(t.account()!.v2, account.v2, label);
        assert.deepEqual(t.local.get('syncCache'), syncCache, label);
        assert.equal(t.server.syncs, 0, `${label}: no sync with that sign-in`);
      }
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
    assert.match((st.serverNote as Json).message, /couldn’t read/);
    assert.equal(t.account()!.v2, undefined);
  });

  it('is erased by signing out; connecting again accepts a real key change', async () => {
    for (const kind of ['chrome', 'firefox'] as const) {
      const t = await openV2(kind);
      t.server.keys = NEWER;
      await t.sync();
      if (kind === 'chrome') assert.ok(t.files.has('nk-v2'), 'second copy');
      const res = await t.send({ type: 'signOut' });
      assert.ok(res.ok);
      const left = JSON.stringify([snapshot(t.local), snapshot(t.session), [...t.files]]);
      assert.ok(!left.includes(GOOD.signatureKeyPair.verifyingKey.slice(40, 90)), `${kind}: erased`);
      assert.equal(t.files.has('nk-v2'), false);
      t.server.keys = OTHER;
      okState(await t.connect());
      assert.equal((await t.sync()).serverNote ?? null, null);
      assert.equal(t.account()!.v2.verifyingKey, OTHER.signatureKeyPair.verifyingKey);
    }
  });
});

it('the official account’s user key really is V2', async () => {
  const stretched = await stretchedFor(OFFICIAL.masterPassword, OFFICIAL.email);
  assert.equal((await unwrapUserKey(OFFICIAL.key, stretched)).version, 2);
});
