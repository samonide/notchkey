// Builds what a save sends. An edit starts from the raw item as the server just gave it and changes only
// what the user touched: a save replaces the whole item there, so anything left out would be erased.
// What we can't send back unchanged is refused.

import { base64ToBytes, bytesToBase64, bytesToUtf8, randomBytes, utf8ToBytes } from './bytes.js';
import { openV2Item, sealV2Item, UnknownPartsError, v2KeyId, wrapV1KeyWithV2, type CborValue } from './cose.js';
import { decryptV1, encryptV1 } from './enc-v1.js';
import type { VerifiedV2Account } from './signature.js';
import {
  checkCipherProtection,
  decryptEncText,
  isSharedCipher,
  requiresUriChecksum,
  unwrapCipherKey,
  verifyV1UriChecksum,
  type RawCipher,
  type UnwrappedUserKey,
} from './vault.js';

/** `was`: the exact address it stood for, or null for a new one. The list replaces all addresses, in this order. */
export interface UriChange {
  was: string | null;
  uri: string;
}

/** Only what the user touched. An empty string clears a value. */
export interface LoginChanges {
  name?: string;
  username?: string;
  password?: string;
  totp?: string;
  notes?: string;
  uris?: UriChange[];
}

/** The exact values, unlike `LoginItemDetail`, which is made for reading. No password and no 2FA key. */
export interface LoginFormValues {
  name: string;
  username: string;
  notes: string;
  uris: string[];
  hasPassword: boolean;
  hasTotp: boolean;
  reprompt: boolean;
  /** How many of each there are. An edit leaves them as they are. */
  attachments: number;
  passkeys: number;
  fields: number;
}

/** The parts with a box in the form. */
export type LoginPart = 'name' | 'username' | 'password' | 'totp' | 'notes' | 'uris';

export type SaveRefusal =
  | 'not_login'
  | 'shared'
  | 'not_allowed'
  | 'deleted'
  | 'protection'
  | 'old_format'
  | 'unknown_parts'
  | 'unreadable'
  | 'bad_address'
  | 'addresses_changed'
  | 'no_name'
  | 'nothing_changed'
  | 'too_big'
  | 'self_check';

export class SaveRefusedError extends Error {
  readonly reason: SaveRefusal;
  /** Every address that `bad_address` is about. */
  readonly addresses?: string[];
  constructor(reason: SaveRefusal, addresses?: string[]) {
    super(reason);
    this.reason = reason;
    this.addresses = addresses;
  }
}

type Json = Record<string, unknown>;
type Sealed = Map<CborValue, CborValue>;

/** An item as the server sends it, with the parts that only saving needs. */
export type StoredItem = RawCipher & {
  revisionDate?: string | null;
  attachments?: unknown;
  folderId?: string | null;
  archivedDate?: string | null;
  edit?: boolean | null;
  passwordHistory?: unknown;
};

/** What goes to the server. Everything secret in it is encrypted. */
export type SaveBody = Json & { type: 1 };

export interface SaveAccount {
  userKey: UnwrappedUserKey;
  /** The signatures checked just now. Null for a V1 account. */
  v2: VerifiedV2Account | null;
  userId: string;
}

/** From this version on, the official apps seal personal logins as a whole. */
const SEALED_SINCE = 2;
/** The same limit as the official apps. */
const MAX_HISTORY = 5;
/** The server refuses more. */
const MAX_DATA_LENGTH = 500_000;

const refuse = (reason: SaveRefusal, addresses?: string[]): never => {
  throw new SaveRefusedError(reason, addresses);
};
const isObject = (v: unknown): v is Json => typeof v === 'object' && v !== null && !Array.isArray(v);
const encText = (text: string, key: Uint8Array) => encryptV1(utf8ToBytes(text), key);
const sealsPersonal = (v2: VerifiedV2Account | null) => v2 !== null && v2.securityVersion >= SEALED_SINCE;

type Opened = { itemKey: Uint8Array; values: LoginFormValues; password: string; totp: string } & (
  | { sealed: Sealed; login: Sealed }
  | { sealed: null; login: Json }
);

function textIn(map: Sealed, key: string): string {
  const v = map.get(key);
  if (v === undefined || v === null) return '';
  return typeof v === 'string' ? v : refuse('unknown_parts');
}

function listIn(map: Sealed, key: string): CborValue[] {
  const v = map.get(key);
  if (v === undefined || v === null) return [];
  return Array.isArray(v) ? v : refuse('unknown_parts');
}

async function openSealed(data: string, itemKey: Uint8Array): Promise<Sealed> {
  const box: unknown = JSON.parse(data);
  if (!isObject(box) || Object.keys(box).length !== 3 || box.format_version !== 1) return refuse('unknown_parts');
  if (typeof box.wrapped_cek !== 'string' || typeof box.envelope !== 'string') return refuse('unknown_parts');
  return openV2Item(base64ToBytes(box.envelope), await decryptV1(box.wrapped_cek, itemKey), true);
}

const count = (v: unknown) => (Array.isArray(v) ? v.length : 0);
const keptOf = (raw: StoredItem, passkeys: unknown, fields: unknown) => ({
  reprompt: raw.reprompt === 1,
  attachments: count(raw.attachments),
  passkeys: count(passkeys),
  fields: count(fields),
});

async function openFields(raw: StoredItem, itemKey: Uint8Array, account: SaveAccount): Promise<Opened> {
  const { login } = raw;
  if (!isObject(login) || (raw.data ?? null) !== null) return refuse('unknown_parts');
  if (raw.passwordHistory != null && !Array.isArray(raw.passwordHistory)) return refuse('unknown_parts');
  const rows = login.uris ?? [];
  if (!Array.isArray(rows)) return refuse('unknown_parts');
  const uris: string[] = [];
  const bad: string[] = [];
  for (const row of rows) {
    const uri = await decryptEncText(row?.uri, itemKey);
    const required = requiresUriChecksum(raw, account.userKey.version);
    // Writing a new checksum would vouch for an address that the server may have swapped.
    if (!(await verifyV1UriChecksum(uri, row?.uriChecksum, itemKey, required))) bad.push(uri);
    uris.push(uri);
  }
  if (bad.length > 0) refuse('bad_address', bad);
  const text = (enc: string | null | undefined) => decryptEncText(enc, itemKey);
  const [name, username, notes] = [await text(raw.name), await text(login.username), await text(raw.notes)];
  const [password, totp] = [await text(login.password), await text(login.totp)];
  const values = { name, username, notes, uris, hasPassword: password !== '', hasTotp: totp !== '', ...keptOf(raw, login.fido2Credentials, raw.fields) };
  return { itemKey, values, password, totp, sealed: null, login };
}

/** Opens an item for editing, or refuses with the reason. */
async function openForEdit(raw: StoredItem, account: SaveAccount): Promise<Opened> {
  if (raw.type !== 1) refuse('not_login');
  if (isSharedCipher(raw)) refuse('shared');
  if (raw.deletedDate) refuse('deleted');
  if (raw.edit === false || raw.viewPassword === false) refuse('not_allowed');
  if (!checkCipherProtection(raw).ok) refuse('protection');
  const hasBox = typeof raw.data === 'string';
  if (hasBox !== sealsPersonal(account.v2)) refuse('old_format');
  if (hasBox && !raw.key) refuse('unknown_parts');
  try {
    const itemKey = raw.key ? await unwrapCipherKey(raw.key, account.userKey) : account.userKey.rawKey;
    if (!hasBox) return await openFields(raw, itemKey, account);
    if (raw.name || raw.login || raw.notes || raw.fields || raw.passwordHistory) refuse('unknown_parts');
    const sealed = await openSealed(raw.data as string, itemKey);
    const login = sealed.get('typeData');
    if (!(login instanceof Map) || login.get('type') !== 'login') return refuse('unknown_parts');
    listIn(sealed, 'passwordHistory');
    const uris = listIn(login, 'uris').map((row) => (row instanceof Map ? textIn(row, 'uri') : refuse('unknown_parts')));
    const [password, totp] = [textIn(login, 'password'), textIn(login, 'totp')];
    const values = {
      name: textIn(sealed, 'name'),
      username: textIn(login, 'username'),
      notes: textIn(sealed, 'notes'),
      uris,
      hasPassword: password !== '',
      hasTotp: totp !== '',
      ...keptOf(raw, login.get('fido2Credentials'), sealed.get('fields')),
    };
    return { itemKey, values, password, totp, sealed, login };
  } catch (err) {
    if (err instanceof SaveRefusedError) throw err;
    return refuse(err instanceof UnknownPartsError ? 'unknown_parts' : 'unreadable');
  }
}

export async function readFormValues(raw: StoredItem, account: SaveAccount): Promise<LoginFormValues> {
  return (await openForEdit(raw, account)).values;
}

const TEXTS = ['name', 'username', 'password', 'totp', 'notes'] as const;

/** Every part of the form, with the password and the 2FA key. Only for drafts, never for an answer. */
async function readParts(raw: StoredItem, account: SaveAccount): Promise<Record<(typeof TEXTS)[number], string> & { uris: string[] }> {
  const { values, password, totp } = await openForEdit(raw, account);
  const { name, username, notes, uris } = values;
  return { name, username, password, totp, notes, uris };
}

/** Which parts of the form differ between two versions of a login. */
export async function changedParts(before: StoredItem, after: StoredItem, account: SaveAccount): Promise<LoginPart[]> {
  const [a, b] = [await readParts(before, account), await readParts(after, account)];
  return ([...TEXTS, 'uris'] as const).filter((part) => plain(a[part]) !== plain(b[part]));
}

/** The login as the user saw it with the typing on top, for saving it as a new one. */
export async function asNewLogin(seen: StoredItem, changes: LoginChanges, account: SaveAccount): Promise<LoginChanges> {
  const { uris, ...texts } = await readParts(seen, account);
  const rows = changes.uris ?? uris.map((uri) => ({ was: uri, uri }));
  return { ...texts, ...changes, uris: rows.map(({ uri }) => ({ was: null, uri })) };
}

/** Drops everything that is the same as before, so that opening and saving sends nothing. */
function realChanges(changes: LoginChanges, now: Record<(typeof TEXTS)[number], string>, uris: string[]): LoginChanges {
  const real: LoginChanges = {};
  for (const key of TEXTS) {
    const next = changes[key];
    if (next !== undefined && next !== now[key]) real[key] = next;
  }
  if (changes.uris) {
    // An emptied row is a removed address.
    const rows = changes.uris.filter((row) => row.uri !== '');
    if (rows.length !== uris.length || rows.some((row, i) => row.uri !== uris[i] || row.was !== uris[i])) real.uris = rows;
  }
  if (real.name === '') refuse('no_name');
  return real;
}

/** For each new row the old one it stands for, each used once. */
function matchRows<T>(rows: UriChange[], uris: string[], old: T[]): Array<{ uri: string; old: T | null; same: boolean }> {
  const free = uris.map((uri, i) => ({ uri, row: old[i]! }));
  return rows.map(({ was, uri }) => {
    if (was === null) return { uri, old: null, same: false };
    const at = free.findIndex((f) => f.uri === was);
    // The list the user edited is not the list that is there now.
    if (at < 0) return refuse('addresses_changed');
    return { uri, old: free.splice(at, 1)[0]!.row, same: was === uri };
  });
}

/** The old password goes first and only the newest five stay, as in the official apps. */
const withHistory = <T>(old: T[], entry: T): T[] => [entry, ...old].slice(0, MAX_HISTORY);

function changeSealed(open: Opened & { sealed: Sealed }, change: LoginChanges, now: string): Sealed {
  const login = new Map(open.login as Sealed);
  const content = new Map(open.sealed);
  const set = (map: Sealed, key: string, text: string | undefined) => {
    if (text !== undefined) map.set(key, text === '' ? null : text);
  };
  set(content, 'name', change.name);
  set(content, 'notes', change.notes);
  set(login, 'username', change.username);
  set(login, 'password', change.password);
  set(login, 'totp', change.totp);
  if (change.password !== undefined) {
    login.set('passwordRevisionDate', now);
    if (open.password) {
      const entry: Sealed = new Map([['password', open.password], ['lastUsedDate', now]]);
      content.set('passwordHistory', withHistory(listIn(content, 'passwordHistory'), entry));
    }
  }
  if (change.uris) {
    const rows = matchRows(change.uris, open.values.uris, listIn(login, 'uris') as Sealed[]);
    login.set('uris', rows.map(({ uri, old }) => (old ? new Map(old).set('uri', uri) : new Map<CborValue, CborValue>([['uri', uri], ['match', null]]))));
  }
  return content.set('typeData', login);
}

async function changeFields(raw: StoredItem, open: Opened & { sealed: null }, change: LoginChanges, now: string): Promise<Json> {
  const key = open.itemKey;
  const enc = async (text: string) => (text === '' ? null : encText(text, key));
  const login: Json = { ...open.login };
  const parts: Json = { name: raw.name, notes: raw.notes, login, fields: raw.fields, passwordHistory: raw.passwordHistory };
  if (change.name !== undefined) parts.name = await enc(change.name);
  if (change.notes !== undefined) parts.notes = await enc(change.notes);
  if (change.username !== undefined) login.username = await enc(change.username);
  if (change.totp !== undefined) login.totp = await enc(change.totp);
  if (change.password !== undefined) {
    if (open.password) {
      // The same key and the same text, so the encrypted password moves over as it is.
      const entry = { password: login.password, lastUsedDate: now };
      parts.passwordHistory = withHistory((raw.passwordHistory as unknown[] | null) ?? [], entry);
    }
    login.password = await enc(change.password);
    login.passwordRevisionDate = now;
  }
  if (change.uris) {
    const rows = matchRows(change.uris, open.values.uris, (login.uris as Json[] | null) ?? []);
    login.uris = await Promise.all(rows.map(async ({ uri, old, same }) => {
      if (old && same) return old;
      return { match: null, ...old, uri: await encText(uri, key), uriChecksum: await encText(await checksumOf(uri), key) };
    }));
    // The server makes this copy of the first address itself.
    login.uri = (login.uris as Json[])[0]?.uri ?? null;
  }
  return parts;
}

async function checksumOf(uri: string): Promise<string> {
  return bytesToBase64(new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array(utf8ToBytes(uri)))));
}

async function sealedParts(content: Sealed, itemKey: Uint8Array): Promise<Json> {
  const { envelope, key } = await sealV2Item(content);
  const wrapped = await encryptV1(key, itemKey);
  key.fill(0);
  const data = JSON.stringify({ format_version: 1, wrapped_cek: wrapped, envelope: bytesToBase64(envelope) });
  return data.length > MAX_DATA_LENGTH ? refuse('too_big') : { data };
}

const madeFor = (account: SaveAccount): Json => ({
  encryptedFor: account.userId,
  ...(account.userKey.version === 2 && { encryptedByKeyId: v2KeyId(account.userKey.rawKey) }),
});

/** Maps as lists of pairs, so that the order of the parts counts too. */
const plain = (v: unknown): string =>
  JSON.stringify(v, (_k, x: unknown) => (x instanceof Map ? { map: [...x] } : x instanceof Uint8Array ? { bytes: [...x] } : (x ?? null)));

/** Reads back what is about to be sent. It must be the old item plus exactly these changes. */
async function selfCheck(raw: StoredItem, before: Opened, body: SaveBody, change: LoginChanges, account: SaveAccount): Promise<void> {
  const after = await openForEdit({ id: raw.id, ...body } as StoredItem, account);
  const want = {
    name: change.name ?? before.values.name,
    username: change.username ?? before.values.username,
    notes: change.notes ?? before.values.notes,
    password: change.password ?? before.password,
    totp: change.totp ?? before.totp,
    uris: change.uris?.map((row) => row.uri) ?? before.values.uris,
  };
  const { password, totp } = after;
  const { name, username, notes, uris } = after.values;
  if (plain(want) !== plain({ name, username, notes, password, totp, uris })) refuse('self_check');

  // With the touched parts put back, nothing may differ from the old item.
  const passwordParts = change.password === undefined ? [] : ['password', 'passwordRevisionDate'];
  const inLogin = [
    ...passwordParts,
    ...(change.username === undefined ? [] : ['username']),
    ...(change.totp === undefined ? [] : ['totp']),
    ...(change.uris ? ['uris', 'uri'] : []),
  ];
  const inItem = [
    ...(change.name === undefined ? [] : ['name']),
    ...(change.notes === undefined ? [] : ['notes']),
    ...(change.password !== undefined && before.password ? ['passwordHistory'] : []),
  ];
  const parts = (open: Opened, item: Json): { top: Json; login: Json; history: unknown[] } => {
    const top: Json = open.sealed ? Object.fromEntries(open.sealed) : { name: item.name, notes: item.notes, fields: item.fields, passwordHistory: item.passwordHistory };
    const login: Json = open.sealed ? Object.fromEntries(open.login as Sealed) : { ...(open.login as Json) };
    const history = (top.passwordHistory as unknown[] | null | undefined) ?? [];
    delete top.typeData;
    for (const key of inItem) delete top[key];
    for (const key of inLogin) delete login[key];
    return { top, login, history };
  };
  const [old, next] = [parts(before, raw as unknown as Json), parts(after, body)];
  if (plain([old.top, old.login]) !== plain([next.top, next.login])) refuse('self_check');
  if (inItem.includes('passwordHistory')) {
    const [entry, ...rest] = next.history;
    const kept = entry instanceof Map ? entry.get('password') : bytesToUtf8(await decryptV1(String((entry as Json).password), before.itemKey));
    if (kept !== before.password || plain(rest) !== plain(old.history.slice(0, MAX_HISTORY - 1))) refuse('self_check');
  }
}

/** The request that changes `raw`, or a refusal. */
export async function buildEdit(raw: StoredItem, changes: LoginChanges, account: SaveAccount, now: Date): Promise<SaveBody> {
  const open = await openForEdit(raw, account);
  const change = realChanges(changes, { ...open.values, password: open.password, totp: open.totp }, open.values.uris);
  if (Object.keys(change).length === 0) refuse('nothing_changed');
  const at = now.toISOString();
  const parts = open.sealed
    ? await sealedParts(changeSealed(open as Opened & { sealed: Sealed }, change, at), open.itemKey)
    : await changeFields(raw, open as Opened & { sealed: null }, change, at);
  // Every part the server erases when it is left out. It drops parts it doesn't know, so those can't be kept.
  const body: SaveBody = {
    ...madeFor(account),
    type: 1,
    folderId: raw.folderId ?? null,
    favorite: raw.favorite ?? false,
    reprompt: raw.reprompt ?? 0,
    archivedDate: raw.archivedDate ?? null,
    key: raw.key ?? null,
    ...parts,
    lastKnownRevisionDate: raw.revisionDate,
  };
  try {
    await selfCheck(raw, open, body, change, account);
  } catch {
    refuse('self_check');
  }
  return body;
}

/** The request for a new login, in the format that the official apps use for this account. */
export async function buildCreate(changes: LoginChanges, account: SaveAccount, reprompt = false): Promise<SaveBody> {
  const uris = (changes.uris ?? []).map((row) => row.uri).filter((uri) => uri !== '');
  if (!changes.name) return refuse('no_name');
  const itemKey = randomBytes(64);
  const { rawKey } = account.userKey;
  const text = (v: string | undefined) => v || null;
  let parts: Json;
  if (sealsPersonal(account.v2)) {
    const login: Sealed = new Map<CborValue, CborValue>([
      ['type', 'login'],
      ['username', text(changes.username)],
      ['password', text(changes.password)],
      ['passwordRevisionDate', null],
    ]);
    if (uris.length > 0) {
      login.set('uris', uris.map((uri) => new Map<CborValue, CborValue>([['uri', uri], ['match', null]])));
    }
    login.set('totp', text(changes.totp)).set('autofillOnPageLoad', null).set('httpAuthenticationEnabled', false);
    const content: Sealed = new Map<CborValue, CborValue>([
      ['name', changes.name],
      ['notes', text(changes.notes)],
      ['typeData', login],
    ]);
    parts = {
      key: `7.${bytesToBase64(await wrapV1KeyWithV2(itemKey, rawKey))}`,
      ...(await sealedParts(content, itemKey)),
    };
  } else {
    if (account.userKey.version !== 1) refuse('old_format');
    const enc = async (v: string | undefined) => (v ? encText(v, itemKey) : null);
    parts = {
      key: await encryptV1(itemKey, rawKey),
      name: await enc(changes.name),
      notes: await enc(changes.notes),
      login: {
        username: await enc(changes.username),
        password: await enc(changes.password),
        totp: await enc(changes.totp),
        uris: await Promise.all(uris.map(async (uri) => ({ uri: await enc(uri), uriChecksum: await enc(await checksumOf(uri)), match: null }))),
      },
    };
  }
  const body: SaveBody = { ...madeFor(account), type: 1, favorite: false, reprompt: reprompt ? 1 : 0, ...parts, lastKnownRevisionDate: null };
  try {
    const { values, password, totp } = await openForEdit(body as unknown as StoredItem, account);
    const sent = [changes.name, changes.username ?? '', changes.notes ?? '', changes.password ?? '', changes.totp ?? '', uris];
    if (plain(sent) !== plain([values.name, values.username, values.notes, password, totp, values.uris])) refuse('self_check');
  } catch {
    refuse('self_check');
  }
  return body;
}

const DATE_RE = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d/;

/** Nothing, null and an empty list are the same to the server, and it writes dates in its own way. */
function isSame(sent: unknown, got: unknown): boolean {
  const empty = (v: unknown) => v === null || v === undefined || (Array.isArray(v) && v.length === 0);
  if (empty(sent) || empty(got)) return empty(sent) && empty(got);
  if (Array.isArray(sent)) {
    return Array.isArray(got) && sent.length === got.length && sent.every((v, i) => isSame(v, got[i]));
  }
  if (isObject(sent)) return isObject(got) && Object.keys({ ...sent, ...got }).every((k) => isSame(sent[k], got[k]));
  if (typeof sent === 'string' && typeof got === 'string' && DATE_RE.test(sent) && DATE_RE.test(got)) {
    return Date.parse(sent) === Date.parse(got);
  }
  return sent === got;
}

const STORED_PARTS = ['type', 'folderId', 'favorite', 'reprompt', 'archivedDate', 'key', 'data', 'name', 'notes', 'login', 'fields', 'passwordHistory'];

/** Whether the item on the server is exactly what this request asked for. */
export function isStored(body: SaveBody, item: StoredItem): boolean {
  // The server copies the first address to `login.uri` itself.
  const withoutCopy = (v: unknown) => (isObject(v) ? { ...v, uri: null } : v);
  const got: Json = { ...item, login: withoutCopy(item.login) };
  body = { ...body, login: withoutCopy(body.login) };
  return !isSharedCipher(item) && !item.deletedDate && STORED_PARTS.every((part) => isSame(body[part], got[part]));
}
