// A made-up Vaultwarden for saving: it stores, drops and refuses as 1.38.0 does. Answers can be cut, held or faked.
import { createBackgroundController } from '../src/background/controller.js';
import { base64ToBytes, bytesToBase64, bytesToUtf8, randomBytes, utf8ToBytes } from '../src/crypto/bytes.js';
import { decryptV2LegacyKey, openV2Item, sealV2Item, wrapV1KeyWithV2, type CborValue } from '../src/crypto/cose.js';
import { decryptV1, encryptV1 } from '../src/crypto/enc-v1.js';
import { deriveMasterKey, stretchMasterKey } from '../src/crypto/kdf.js';
import type { SaveAccount, StoredItem } from '../src/crypto/save.js';
import { checkAccountKeys } from '../src/crypto/signature.js';
import type { WebExtApi } from '../src/platform/ext.js';
import type { BgSaveRequest } from '../src/types/messages.js';
import { makeV2UserKey, signedAccountKeys } from './v2-account-keys.js';

export type Json = Record<string, any>;
export type Version = 1 | 2;
type Sealed = Map<CborValue, CborValue>;

const SERVER = 'https://vault.example.test';
const EMAIL = 'alice@example.test';
export const PASSWORD = 'made-up master password 1';
export const USER_ID = '11111111-2222-4333-8444-555555555555';
const KDF = { kdf: 0 as const, iterations: 600_000 };
const stretched = await stretchMasterKey(await deriveMasterKey(PASSWORD, EMAIL, KDF));

export const RAW: Record<Version, Uint8Array> = { 1: randomBytes(64), 2: makeV2UserKey() };
const WRAPPED: Record<Version, string> = { 1: await encryptV1(RAW[1], stretched), 2: await encryptV1(RAW[2], stretched) };
export const KEYS: Record<Version, Json> = {
  1: {
    publicKeyEncryptionKeyPair: { wrappedPrivateKey: '2.AAAA|AAAA|AAAA', publicKey: 'AAAA', signedPublicKey: null },
    signatureKeyPair: null,
    securityState: null,
  },
  2: await signedAccountKeys({ userKey: RAW[2] }),
};
export const LOW_VERSION = await signedAccountKeys({ userKey: RAW[2], version: 1 });
const V2_NOTE = (await checkAccountKeys(KEYS[2], KEYS[2]!.publicKeyEncryptionKeyPair.wrappedPrivateKey, { version: 2, rawKey: RAW[2] }))!;

export const accountOf = (version: Version): SaveAccount => ({
  userKey: { version, rawKey: RAW[version] },
  v2: version === 2 ? V2_NOTE : null,
  userId: USER_ID,
});

// --- Items ---------------------------------------------------------------------------------

export const encWith = (key: Uint8Array) => (text: string) => encryptV1(utf8ToBytes(text), key);
export const checksum = async (uri: string) =>
  bytesToBase64(new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array(utf8ToBytes(uri)))));
export const PASSKEY = { credentialId: 'made-up', keyValue: 'secret key bytes', rpId: 'a.example.test', counter: 0, discoverable: true };
export const NOTES = '\ufeffline one\r\nline two \u{1f511}\n';
export const HIDDEN = ' hidden value ';

let made = 0;
const outer = (id: string): Json => ({
  id,
  object: 'cipherDetails',
  type: 1,
  organizationId: null,
  folderId: 'folder-1',
  favorite: true,
  reprompt: 0,
  archivedDate: '2026-11-01T10:00:00.123456Z',
  deletedDate: null,
  creationDate: '2026-10-01T10:00:00.000000Z',
  revisionDate: '2026-10-02T10:00:00.123456Z',
  attachments: [{ id: 'att-1', key: '2.keep' }],
  edit: true,
  viewPassword: true,
  data: null,
  name: null,
  notes: null,
  login: null,
  fields: null,
  passwordHistory: null,
});

export async function wrapItemKey(version: Version, itemKey: Uint8Array): Promise<string> {
  return version === 1 ? encryptV1(itemKey, RAW[1]) : `7.${bytesToBase64(await wrapV1KeyWithV2(itemKey, RAW[2]))}`;
}

/** An item with something in every part, as an official app would have saved it. */
export async function makeItem(version: Version, opts: { keyed?: boolean; patch?: (item: Json) => void; content?: (c: Sealed) => void } = {}): Promise<Json> {
  const item = outer(`login-${++made}`);
  const itemKey = version === 2 || opts.keyed !== false ? randomBytes(64) : RAW[1];
  if (itemKey !== RAW[1]) item.key = await wrapItemKey(version, itemKey);
  else item.key = null;
  const uris: Array<[string, number | null]> = [[' https://a.example.test/x ', null], ['https://b.example.test', 1]];
  if (version === 2) {
    const content: Sealed = new Map<CborValue, CborValue>([
      ['name', ' Made up '],
      ['notes', NOTES],
      ['typeData', new Map<CborValue, CborValue>([
        ['type', 'login'],
        ['username', 'alice '],
        ['password', ' old password '],
        ['passwordRevisionDate', '2026-10-01T00:00:00Z'],
        ['uris', uris.map(([uri, match]) => new Map<CborValue, CborValue>([['uri', uri], ['match', match]]))],
        ['totp', 'JBSWY3DPEHPK3PXP'],
        ['autofillOnPageLoad', null],
        ['httpAuthenticationEnabled', false],
        ['fido2Credentials', [new Map<CborValue, CborValue>(Object.entries(PASSKEY))]],
        ['future', new Map<CborValue, CborValue>([['z', -5], ['a', new Uint8Array([1, 2])]])],
      ])],
      ['fields', [new Map<CborValue, CborValue>([['name', 'pin'], ['value', HIDDEN], ['type', 1], ['linkedId', null]])]],
      ['passwordHistory', [1, 2, 3, 4, 5].map((n) => new Map<CborValue, CborValue>([['password', `older ${n}`], ['lastUsedDate', '2026-09-01T00:00:00Z']]))],
    ]);
    opts.content?.(content);
    item.data = await sealData(content, itemKey);
  } else {
    const enc = encWith(itemKey);
    item.name = await enc(' Made up ');
    item.notes = await enc(NOTES);
    item.fields = [{ name: await enc('pin'), value: await enc(HIDDEN), type: 1, linkedId: null, future: 'kept' }];
    item.passwordHistory = await Promise.all([1, 2, 3, 4, 5].map(async (n) => ({ password: await enc(`older ${n}`), lastUsedDate: '2026-09-01T00:00:00.000000Z' })));
    item.login = {
      username: await enc('alice '),
      password: await enc(' old password '),
      passwordRevisionDate: '2026-10-01T00:00:00.000000Z',
      totp: await enc('JBSWY3DPEHPK3PXP'),
      uris: await Promise.all(uris.map(async ([uri, match]) => ({ uri: await enc(uri), uriChecksum: await enc(await checksum(uri)), match }))),
      fido2Credentials: [{ credentialId: await enc('made-up'), keyValue: await enc('secret key bytes') }],
      autofillOnPageLoad: null,
      future: { kept: true },
    };
    item.login.uri = item.login.uris[0].uri;
  }
  opts.patch?.(item);
  return item;
}

export async function sealData(content: Sealed, itemKey: Uint8Array): Promise<string> {
  const { envelope, key } = await sealV2Item(content);
  return JSON.stringify({ format_version: 1, wrapped_cek: await encryptV1(key, itemKey), envelope: bytesToBase64(envelope) });
}

export async function itemKeyOf(item: Json): Promise<Uint8Array> {
  if (!item.key) return RAW[1];
  return item.key.startsWith('7.') ? decryptV2LegacyKey(base64ToBytes(item.key.slice(2)), RAW[2]) : decryptV1(item.key, RAW[1]);
}

/** Everything in an item as readable text, by the parts of the old format, with an own small reader. */
export async function readItem(item: Json): Promise<Json> {
  const key = await itemKeyOf(item);
  const walk = async (v: any): Promise<any> => {
    if (typeof v === 'string' && /^2\.[^|]+\|/.test(v)) return bytesToUtf8(await decryptV1(v, key));
    if (Array.isArray(v)) return Promise.all(v.map(walk));
    if (v instanceof Map) return walk(Object.fromEntries(v));
    if (v instanceof Uint8Array) return [...v];
    if (v && typeof v === 'object') return Object.fromEntries(await Promise.all(Object.entries(v).map(async ([k, x]) => [k, await walk(x)])));
    return v;
  };
  if (item.data) {
    const box = JSON.parse(item.data);
    const { typeData, ...rest } = await walk(await openV2Item(base64ToBytes(box.envelope), await decryptV1(box.wrapped_cek, key)));
    return { ...rest, login: typeData };
  }
  return walk({ name: item.name, notes: item.notes, login: item.login, fields: item.fields, passwordHistory: item.passwordHistory });
}

// --- Server --------------------------------------------------------------------------------

export const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
const micros = (d: string) => new Date(d).toISOString().replace('Z', '000Z');

export type Call = { method: string; path: string; body?: Json };
type Hook = (call: Call, real: () => Response) => Response | Promise<Response>;

export function makeServer(version: Version, items: Json[]) {
  const server = {
    items: new Map<string, Json>(items.map((i) => [i.id, i])),
    calls: [] as Call[],
    profile: {
      id: USER_ID,
      key: WRAPPED[version],
      privateKey: KEYS[version]!.publicKeyEncryptionKeyPair.wrappedPrivateKey,
      accountKeys: KEYS[version] as Json,
      organizations: [],
    } as Json,
    token: 'token-1',
    /** Can answer instead of the server, before or after it did its work */
    hook: null as Hook | null,
    writes: () => server.calls.filter((c) => c.method !== 'GET'),
    /** Another device saves */
    touch(id: string, patch: Json = {}) {
      const at = new Date(Date.now()).toISOString().replace('Z', '777Z');
      server.items.set(id, { ...server.items.get(id)!, ...patch, revisionDate: at });
    },
  };
  let created = 0;
  const store = (id: string, body: Json, old?: Json): Json => {
    const isBox = typeof body.data === 'string' && 'format_version' in JSON.parse(body.data);
    const login = !isBox && body.login ? { ...body.login, uri: body.login.uris?.[0]?.uri ?? null } : null;
    if (login?.passwordRevisionDate) login.passwordRevisionDate = micros(login.passwordRevisionDate);
    const item = {
      ...outer(id),
      attachments: old?.attachments ?? null,
      creationDate: old?.creationDate ?? micros(new Date().toISOString()),
      revisionDate: new Date().toISOString().replace('Z', `${String(server.calls.length).padStart(3, '0')}Z`),
      folderId: body.folderId ?? null,
      favorite: body.favorite ?? old?.favorite ?? false,
      reprompt: body.reprompt ?? 0,
      archivedDate: body.archivedDate ?? null,
      key: body.key ?? null,
      data: isBox ? body.data : null,
      name: isBox ? null : body.name,
      notes: isBox ? null : (body.notes ?? null),
      login,
      fields: isBox ? null : (body.fields ?? null),
      passwordHistory: isBox || !body.passwordHistory ? null : body.passwordHistory.map((h: Json) => ({ ...h, lastUsedDate: micros(h.lastUsedDate) })),
    };
    server.items.set(id, item);
    return item;
  };
  const answer = (call: Call, auth: string): Response => {
    const { method, path, body } = call;
    if (path === '/identity/connect/token') {
      server.token = 'token-2';
      return json(200, { access_token: server.token, refresh_token: 'refresh' });
    }
    if (auth !== `Bearer ${server.token}`) return json(401, { message: 'expired' });
    if (path === '/api/accounts/profile') return json(200, server.profile);
    if (path === '/api/sync') return json(200, { profile: server.profile, ciphers: [...server.items.values()] });
    const id = path.split('/')[3];
    if (method === 'POST') return json(200, store(`created-${++created}`, body!));
    const old = server.items.get(id!);
    if (!old) return json(400, { message: "Cipher doesn't exist" });
    if (method === 'GET') return json(200, old);
    if (Date.parse(old.revisionDate) - Date.parse(body!.lastKnownRevisionDate) >= 2000) {
      return json(400, { message: 'The client copy of this cipher is out of date. Resync the client and try again.' });
    }
    return json(200, store(id!, body!, old));
  };
  const fetchImpl = (async (input: unknown, init?: RequestInit) => {
    const text = String(init?.body ?? '');
    const call: Call = { method: init?.method ?? 'GET', path: new URL(String(input)).pathname, ...(text.startsWith('{') && { body: JSON.parse(text) }) };
    const auth = (init?.headers as Record<string, string>)?.Authorization ?? '';
    if (call.path.startsWith('/api')) server.calls.push(call);
    // Real answers are read from the network, so never the same object twice
    const real = () => answer(call, auth);
    const res = await (server.hook ? server.hook(call, real) : real());
    init?.signal?.throwIfAborted();
    return res;
  }) as typeof fetch;
  return { ...server, server, fetchImpl };
}

// --- Browser -------------------------------------------------------------------------------

export function makeBrowser() {
  const area = (map: Map<string, unknown>, hooks: { set?: (items: Json) => void }) => ({
    async get(keys?: string | string[] | null) {
      const names = keys == null ? [...map.keys()] : Array.isArray(keys) ? keys : [keys];
      return structuredClone(Object.fromEntries(names.filter((k) => map.has(k)).map((k) => [k, map.get(k)])));
    },
    async set(items: Json) {
      await hooks.set?.(items);
      for (const [k, v] of Object.entries(items)) map.set(k, structuredClone(v));
    },
    async remove(keys: string | string[]) {
      for (const k of [keys].flat()) map.delete(k);
    },
    async clear() {
      map.clear();
    },
  });
  const [local, session] = [new Map<string, any>(), new Map<string, any>()];
  const hooks = { local: {} as { set?: (i: Json) => void | Promise<void> }, session: {} as { set?: (i: Json) => void | Promise<void> } };
  const messages: unknown[] = [];
  const ext = {
    storage: { local: area(local, hooks.local), session: area(session, hooks.session) },
    alarms: { async create() {}, async clear() { return true; }, onAlarm: { addListener() {} } },
    permissions: { async contains() { return true; }, async request() { return true; } },
    runtime: { id: 'x', getURL: (p: string) => `x://${p}`, async sendMessage(m: unknown) { messages.push(m); }, onMessage: { addListener() {} } },
  } as unknown as WebExtApi;
  return { ext, local, session, hooks, messages };
}

/** An unlocked notchkey that synced these items. */
export async function setup(version: Version, items: Json[] = []) {
  const { server, fetchImpl } = makeServer(version, items);
  const browser = makeBrowser();
  const clock = { offset: 0 };
  const { encryptRefreshToken } = await import('../src/crypto/token.js');
  const binding = { serverUrl: SERVER, email: EMAIL, deviceId: 'device-1' };
  const userKey = { version, rawKey: RAW[version] };
  browser.local.set('account', {
    ...binding,
    kdf: KDF,
    wrappedUserKey: WRAPPED[version],
    encryptedRefreshToken: await encryptRefreshToken('refresh', userKey, binding),
    ...(version === 2 && { v2: V2_NOTE }),
  });
  browser.local.set('syncCache', { syncedAt: Date.now() - 60_000, ciphers: structuredClone(items) });
  browser.local.set('stateEpoch', 1);
  const unlockQuietly = () => {
    browser.session.set('userKeyB64', bytesToBase64(RAW[version]));
    browser.session.set('userKeyVersion', version);
    browser.session.set('accessToken', server.token);
    browser.session.set('lockAt', null);
    browser.session.set('stayDuration', 'browser');
  };
  unlockQuietly();
  const start = () =>
    createBackgroundController(browser.ext, fetchImpl, {
      now: () => Date.now() + clock.offset,
      generate: async () => ({ ok: true, value: 'Generated-1!' }),
    });
  const app = {
    server,
    ...browser,
    clock,
    controller: start(),
    /** The browser stopped the background part and starts it again */
    restart: () => (app.controller = start()),
    ask: (req: BgSaveRequest): Promise<any> => app.controller.handleSaveMessage(req),
    unlock: () => app.controller.handleMessage({ type: 'unlock', masterPassword: PASSWORD, stayDuration: 'browser' }),
    cached: (id: string): Json | undefined => browser.local.get('syncCache').ciphers.find((c: Json) => c.id === id),
    /** Opens the form and saves these changes as the popup would */
    async save(itemId: string | null, changes: Json, more: Json = {}): Promise<any> {
      const form = await app.ask({ type: 'openForm', itemId, masterPassword: more.masterPassword });
      if (!form.ok) throw new Error(`form: ${form.reason}`);
      return app.ask({ type: 'save', form: form.form, rev: form.rev, base: form.draft ? form.draft.base : form.revision, changes, ...more });
    },
  };
  return app;
}
export type App = Awaited<ReturnType<typeof setup>>;
export const asStored = (item: Json) => item as unknown as StoredItem;
