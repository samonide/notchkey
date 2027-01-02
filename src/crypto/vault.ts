import type { VaultItemSummary } from '../types/vault.js';
import { base64ToBytes, bytesToBase64, bytesToUtf8, utf8ToBytes } from './bytes.js';
import { decryptV2, decryptV2LegacyKey, isV2Key, openV2Item, type CborValue } from './cose.js';
import { decryptV1, decryptV1String, parseEncString } from './enc-v1.js';

export interface UnwrappedUserKey {
  version: 1 | 2;
  rawKey: Uint8Array;
}

/**
 * The kind of account the vault belongs to. Always pass the account's own version: an organisation
 * key looks like V1 even in a V2 account, so the key that opens an item can't tell.
 */
export type AccountVersion = UnwrappedUserKey['version'];

/**
 * Decrypted address entry kept strictly inside the background for the Blood core index.
 * Never sent to the popup in VaultItemSummary.
 */
export interface DecryptedUriEntry {
  uri: string;
  match: number | null;
}

/**
 * Background-only decrypted record for building the Blood WASM index.
 * Contains ONLY id, type, name, username, and URI addresses with match settings.
 * Never contains passwords, notes, 2FA secrets, or keys.
 */
export interface VaultCoreItem {
  id: string;
  type: number;
  name: string;
  username: string;
  uris: DecryptedUriEntry[];
  folderId?: string | null;
  favorite: boolean;
  hasTotp?: boolean;
  /** Only that there is none. The password itself is never decrypted here. */
  noPassword?: boolean;
  shared?: boolean;
  failed: boolean;
}

export interface RawCipherField {
  name?: string | null;
  value?: string | null;
  type?: number | null;
  linkedId?: number | null;
}

export interface RawCipher {
  id: string;
  type: number;
  organizationId?: string | null;
  folderId?: string | null;
  favorite?: boolean | null;
  reprompt?: number | null;
  viewPassword?: boolean | null;
  key?: string | null;
  data?: string | null;
  name?: string | null;
  notes?: string | null;
  fields?: RawCipherField[] | null;
  passwordRevisionDate?: string | null;
  login?: {
    username?: string | null;
    password?: string | null;
    totp?: string | null;
    passwordRevisionDate?: string | null;
    fido2Credentials?: unknown[] | null;
    uris?: Array<{ uri?: string | null; match?: number | null; uriChecksum?: string | null }> | null;
  } | null;
  deletedDate?: string | null;
}

export interface LoginDetailUri {
  uri: string;
  missingHttps: boolean;
}

export type LoginCustomFieldMeta =
  | { index: number; name: string; type: 'text' | 'boolean' | 'linked'; value: string; hasValue: boolean }
  | { index: number; name: string; type: 'hidden' | 'unknown'; hasValue: boolean };

export interface LoginItemDetail {
  id: string;
  name: string;
  username: string;
  host: string;
  uris: LoginDetailUri[];
  omittedUriCount: number;
  notes: string;
  fields: LoginCustomFieldMeta[];
  hasPassword: boolean;
  hasTotp: boolean;
  hasPasskey: boolean;
  passwordRevisionDate: string | null;
  reprompt: boolean;
  viewPassword: boolean;
  favorite: boolean;
  organisation?: string;
}

export type CipherProtectionCheck =
  | { ok: true; reprompt: boolean; viewPassword: boolean; isShared: boolean }
  | { ok: false; error: string };

/** Any organisation id, even an empty or odd one, means the personal key must not be tried. */
export function isSharedCipher(cipher: RawCipher): boolean {
  return cipher.organizationId !== null && cipher.organizationId !== undefined;
}

/**
 * Validates cipher protection flags fail-closed.
 * Unknown or odd values for reprompt or viewPassword are rejected.
 */
export function checkCipherProtection(cipher: RawCipher): CipherProtectionCheck {
  const rep = cipher.reprompt;
  let reprompt = false;
  if (rep === undefined || rep === null || rep === 0) {
    reprompt = false;
  } else if (rep === 1) {
    reprompt = true;
  } else {
    return {
      ok: false,
      error: 'This item has an unrecognized protection setting and can’t be shown here.',
    };
  }

  const vp = cipher.viewPassword;
  let viewPassword = true;
  if (vp === undefined || vp === null || vp === true) {
    viewPassword = true;
  } else if (vp === false) {
    viewPassword = false;
  } else {
    return {
      ok: false,
      error: 'This item has an unrecognized visibility setting and can’t be shown here.',
    };
  }

  const isShared = isSharedCipher(cipher);
  return { ok: true, reprompt, viewPassword, isShared };
}

export async function unwrapUserKey(
  wrappedUserKey: string,
  stretchedMasterKey: Uint8Array,
): Promise<UnwrappedUserKey> {
  const rawKey = await decryptV1(wrappedUserKey, stretchedMasterKey);
  if (isV2Key(rawKey)) {
    return { version: 2, rawKey };
  }
  if (rawKey.length === 64) {
    return { version: 1, rawKey };
  }
  throw new Error('Unrecognized user key format');
}

function extractHost(uri: string | null | undefined): string {
  if (!uri) return '';
  const trimmed = uri.trim();
  if (!trimmed) return '';
  try {
    const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
    return new URL(withScheme).hostname.toLowerCase();
  } catch {
    return trimmed.replace(/^https?:\/\//i, '').replace(/\/.*$/, '').toLowerCase();
  }
}

export async function unwrapCipherKey(
  encCipherKey: string,
  userKey: UnwrappedUserKey,
): Promise<Uint8Array> {
  const parsed = parseEncString(encCipherKey);
  if (parsed.type === 7 && parsed.raw) {
    if (userKey.version !== 2) throw new Error('V2 cipher key requires V2 user key');
    return decryptV2LegacyKey(parsed.raw, userKey.rawKey);
  }
  if (parsed.type === 2) {
    if (userKey.version !== 1) throw new Error('V1 wrapped cipher key requires V1 user key');
    const out = await decryptV1(encCipherKey, userKey.rawKey);
    if (out.length !== 64) throw new Error('Expected 64-byte V1 cipher key');
    return out;
  }
  throw new Error(`Unsupported cipher key type: ${parsed.type}`);
}

export async function decryptEncText(enc: string | null | undefined, key: Uint8Array): Promise<string> {
  if (!enc) return '';
  const parsed = parseEncString(enc);
  if (parsed.type === 7 && parsed.raw) {
    return bytesToUtf8(await decryptV2(parsed.raw, key));
  }
  return decryptV1String(enc, key);
}

function getMapString(map: Map<CborValue, CborValue> | undefined, key: string): string {
  const val = map?.get(key);
  return typeof val === 'string' ? val : '';
}

function parseRawMatch(val: unknown): number | null {
  if (val === undefined || val === null) return null;
  if (typeof val === 'number' && Number.isInteger(val) && val >= 0 && val <= 5) {
    return val;
  }
  return 255;
}

function getMapMatch(map: Map<CborValue, CborValue> | undefined): number | null {
  return parseRawMatch(map?.get('match'));
}

/** Same rule as the official apps: only old logins, saved before checksums existed, may lack one. */
export function requiresUriChecksum(cipher: RawCipher, accountVersion: AccountVersion): boolean {
  return Boolean(cipher.key) || accountVersion !== 1;
}

export async function verifyV1UriChecksum(
  uri: string,
  encChecksum: unknown,
  itemKey: Uint8Array,
  required: boolean,
): Promise<boolean> {
  if (encChecksum === undefined || encChecksum === null || encChecksum === '') {
    return !required;
  }
  if (typeof encChecksum !== 'string') return false;
  try {
    const decrypted = await decryptEncText(encChecksum, itemKey);
    const digest = await crypto.subtle.digest('SHA-256', new Uint8Array(utf8ToBytes(uri)));
    const expected = bytesToBase64(new Uint8Array(digest));
    return decrypted === expected;
  } catch {
    return false;
  }
}

export function normalizeFolderId(raw: unknown): string | null {
  return typeof raw === 'string' && raw.trim().length > 0 ? raw : null;
}

async function decryptSingleCipherForCore(
  cipher: RawCipher,
  userKey: UnwrappedUserKey,
  accountVersion: AccountVersion,
): Promise<VaultCoreItem> {
  const itemKey = cipher.key ? await unwrapCipherKey(cipher.key, userKey) : userKey.rawKey;

  // V2 sealed item: data is a JSON string with format_version, wrapped_cek, envelope
  if (typeof cipher.data === 'string' && cipher.data.trim().startsWith('{')) {
    const envelopeObj = JSON.parse(cipher.data) as {
      format_version?: number;
      wrapped_cek?: string;
      envelope?: string;
    };
    if (
      envelopeObj.format_version === 1 &&
      typeof envelopeObj.wrapped_cek === 'string' &&
      typeof envelopeObj.envelope === 'string'
    ) {
      const cek = await decryptV1(envelopeObj.wrapped_cek, itemKey);
      const content = await openV2Item(base64ToBytes(envelopeObj.envelope), cek);
      const name = getMapString(content, 'name') || '(Unnamed)';
      const typeData = content.get('typeData');
      let username = '';
      let hasTotp = false;
      let noPassword = false;
      const uris: DecryptedUriEntry[] = [];
      if (typeData instanceof Map) {
        username = getMapString(typeData, 'username');
        hasTotp = cipher.type === 1 && getMapString(typeData, 'totp').trim().length > 0;
        noPassword = cipher.type === 1 && !getMapString(typeData, 'password');
        const rawUris = typeData.get('uris');
        if (Array.isArray(rawUris)) {
          for (const u of rawUris) {
            if (u instanceof Map) {
              const uri = getMapString(u, 'uri');
              const match = getMapMatch(u);
              if (uri) uris.push({ uri, match });
            }
          }
        }
      }
      const folderId = normalizeFolderId(cipher.folderId);
      return {
        id: cipher.id,
        type: cipher.type,
        name,
        username,
        uris,
        ...(folderId ? { folderId } : {}),
        favorite: Boolean(cipher.favorite),
        hasTotp,
        ...(noPassword && { noPassword }),
        failed: false,
      };
    }
  }

  // V1 item: individual encrypted fields (never decrypts password, notes, or totp)
  const name = (await decryptEncText(cipher.name, itemKey)) || '(Unnamed)';
  let username = '';
  let hasTotp = false;
  let noPassword = false;
  const uris: DecryptedUriEntry[] = [];
  if (cipher.login) {
    username = await decryptEncText(cipher.login.username, itemKey);
    hasTotp = cipher.type === 1 && Boolean(cipher.login.totp && cipher.login.totp.trim());
    noPassword = cipher.type === 1 && !cipher.login.password;
    if (Array.isArray(cipher.login.uris)) {
      const checksumRequired = requiresUriChecksum(cipher, accountVersion);
      for (const u of cipher.login.uris) {
        const rawUri = await decryptEncText(u.uri, itemKey);
        if (!rawUri) continue;
        const checksumOk = await verifyV1UriChecksum(rawUri, u.uriChecksum, itemKey, checksumRequired);
        if (!checksumOk) continue;
        const uri = rawUri.trim();
        if (!uri) continue;
        const match = parseRawMatch(u.match);
        uris.push({ uri, match });
      }
    }
  }
  const folderId = normalizeFolderId(cipher.folderId);
  return {
    id: cipher.id,
    type: cipher.type,
    name,
    username,
    uris,
    ...(folderId ? { folderId } : {}),
    favorite: Boolean(cipher.favorite),
    hasTotp,
    ...(noPassword && { noPassword }),
    failed: false,
  };
}

/**
 * Decrypts vault items for the background Blood WASM index (excluding items in the bin).
 * Extracts only id, type, name, username, and URIs with their match setting.
 * Failed-decrypt items are marked `failed: true` so they never match any site.
 */
export async function decryptVaultForCore(
  ciphers: RawCipher[],
  userKey: UnwrappedUserKey,
  accountVersion: AccountVersion,
): Promise<VaultCoreItem[]> {
  const results: VaultCoreItem[] = [];
  for (const cipher of ciphers) {
    if (!cipher || typeof cipher !== 'object' || !cipher.id) continue;
    if (cipher.deletedDate) continue;
    const folderId = normalizeFolderId(cipher.folderId);
    if (isSharedCipher(cipher)) {
      results.push({
        id: cipher.id,
        type: cipher.type ?? 1,
        name: 'Shared item',
        username: '',
        uris: [],
        ...(folderId ? { folderId } : {}),
        favorite: Boolean(cipher.favorite),
        shared: true,
        failed: true,
      });
      continue;
    }
    try {
      results.push(await decryptSingleCipherForCore(cipher, userKey, accountVersion));
    } catch {
      results.push({
        id: cipher.id,
        type: cipher.type ?? 1,
        name: 'Can’t read this item',
        username: 'It may be damaged. Nothing was changed.',
        uris: [],
        ...(folderId ? { folderId } : {}),
        favorite: Boolean(cipher.favorite),
        failed: true,
      });
    }
  }
  return results;
}

export async function decryptVaultItems(
  ciphers: RawCipher[],
  userKey: UnwrappedUserKey,
  accountVersion: AccountVersion,
): Promise<VaultItemSummary[]> {
  const coreItems = await decryptVaultForCore(ciphers, userKey, accountVersion);
  const noViewIds = new Set<string>();
  for (const c of ciphers) {
    if (
      c &&
      typeof c === 'object' &&
      typeof c.id === 'string' &&
      c.viewPassword !== undefined &&
      c.viewPassword !== null &&
      c.viewPassword !== true
    ) {
      noViewIds.add(c.id);
    }
  }
  const results: VaultItemSummary[] = coreItems.map((it) => {
    const folderProp = it.folderId ? { folderId: it.folderId } : {};
    if (it.shared) {
      return {
        id: it.id,
        type: it.type,
        name: 'Shared item',
        username: '',
        host: '',
        ...folderProp,
        favorite: it.favorite,
        shared: true,
      };
    }
    if (it.failed) {
      return {
        id: it.id,
        type: it.type,
        name: it.name,
        username: it.username,
        host: '',
        ...folderProp,
        favorite: it.favorite,
        error: 'Can’t read this item',
      };
    }
    let host = '';
    for (const u of it.uris) {
      const h = extractHost(u.uri);
      if (h) {
        host = h;
        break;
      }
    }
    return {
      id: it.id,
      type: it.type,
      name: it.name,
      username: it.username,
      host,
      ...folderProp,
      favorite: it.favorite,
      ...(it.hasTotp && { hasTotp: true }),
      ...(it.noPassword && { noPassword: true }),
      ...(noViewIds.has(it.id) && { viewPassword: false }),
    };
  });
  results.sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));
  return results;
}

function validIsoDate(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const ms = Date.parse(trimmed);
  if (!Number.isFinite(ms)) return null;
  const year = new Date(ms).getUTCFullYear();
  if (year < 1970 || year > 2100) return null;
  return trimmed;
}

function isMissingHttps(uri: string): boolean {
  const trimmed = uri.trim();
  if (!trimmed) return false;
  if (/^http:\/\//i.test(trimmed)) return true;
  // An address saved without http:// or https:// says nothing about the connection, so it gets no warning.
  return false;
}

function linkedFieldLabel(linkedId: unknown): string {
  if (linkedId === 100) return 'Linked to Username';
  if (linkedId === 101) return 'Linked to Password';
  return 'Linked field';
}

async function openV2Content(
  cipher: RawCipher,
  itemKey: Uint8Array,
): Promise<Map<CborValue, CborValue> | null> {
  if (typeof cipher.data !== 'string' || !cipher.data.trim().startsWith('{')) {
    return null;
  }
  const envelopeObj = JSON.parse(cipher.data) as {
    format_version?: number;
    wrapped_cek?: string;
    envelope?: string;
  };
  if (
    envelopeObj.format_version === 1 &&
    typeof envelopeObj.wrapped_cek === 'string' &&
    typeof envelopeObj.envelope === 'string'
  ) {
    const cek = await decryptV1(envelopeObj.wrapped_cek, itemKey);
    return openV2Item(base64ToBytes(envelopeObj.envelope), cek);
  }
  return null;
}

async function extractValidUris(
  cipher: RawCipher,
  itemKey: Uint8Array,
  v2: Map<CborValue, CborValue> | null,
  accountVersion: AccountVersion,
): Promise<{ uris: LoginDetailUri[]; omittedUriCount: number }> {
  const uris: LoginDetailUri[] = [];
  let omittedUriCount = 0;

  if (v2) {
    const typeData = v2.get('typeData');
    if (typeData instanceof Map) {
      const rawUris = typeData.get('uris');
      if (Array.isArray(rawUris)) {
        for (const u of rawUris) {
          if (u instanceof Map) {
            const uri = getMapString(u, 'uri').trim();
            if (uri) uris.push({ uri, missingHttps: isMissingHttps(uri) });
          }
        }
      }
    }
    return { uris, omittedUriCount };
  }

  if (Array.isArray(cipher.login?.uris)) {
    const checksumRequired = requiresUriChecksum(cipher, accountVersion);
    for (const u of cipher.login.uris) {
      const rawUri = await decryptEncText(u.uri, itemKey);
      if (!rawUri) continue;
      const checksumOk = await verifyV1UriChecksum(rawUri, u.uriChecksum, itemKey, checksumRequired);
      if (!checksumOk) {
        omittedUriCount++;
        continue;
      }
      const uri = rawUri.trim();
      if (!uri) continue;
      uris.push({ uri, missingHttps: isMissingHttps(uri) });
    }
  }
  return { uris, omittedUriCount };
}

/**
 * Decrypts a single login cipher for the detail view.
 * NEVER includes the password, hidden field values, or 2FA key in the returned object.
 */
export async function decryptLoginDetailMeta(
  cipher: RawCipher,
  userKey: UnwrappedUserKey,
  protection: { reprompt: boolean; viewPassword: boolean },
  accountVersion: AccountVersion,
): Promise<LoginItemDetail> {
  const itemKey = cipher.key ? await unwrapCipherKey(cipher.key, userKey) : userKey.rawKey;
  const v2 = await openV2Content(cipher, itemKey);

  if (v2) {
    const name = getMapString(v2, 'name') || '(Unnamed)';
    const notes = getMapString(v2, 'notes');
    const typeData = v2.get('typeData');
    let username = '';
    const { uris } = await extractValidUris(cipher, itemKey, v2, accountVersion);
    let hasPassword = false;
    let hasTotp = false;
    let hasPasskey = false;
    let passwordRevisionDate: string | null = null;

    if (typeData instanceof Map) {
      username = getMapString(typeData, 'username');
      hasPassword = getMapString(typeData, 'password').length > 0;
      hasTotp = getMapString(typeData, 'totp').trim().length > 0;
      const fido2 = typeData.get('fido2Credentials');
      hasPasskey = Array.isArray(fido2) && fido2.length > 0;
      passwordRevisionDate = validIsoDate(typeData.get('passwordRevisionDate'));
    }
    if (!passwordRevisionDate) {
      passwordRevisionDate =
        validIsoDate(cipher.login?.passwordRevisionDate) ??
        validIsoDate(cipher.passwordRevisionDate);
    }
    if (!hasPasskey && Array.isArray(cipher.login?.fido2Credentials)) {
      hasPasskey = cipher.login.fido2Credentials.length > 0;
    }

    const fields: LoginCustomFieldMeta[] = [];
    const rawFields = v2.get('fields');
    if (Array.isArray(rawFields)) {
      for (let i = 0; i < rawFields.length; i++) {
        const entry = rawFields[i];
        if (!(entry instanceof Map)) continue;
        const fname = getMapString(entry, 'name');
        const ftype = entry.get('type');
        const fval = getMapString(entry, 'value');
        if (ftype === 0) {
          fields.push({ index: i, name: fname, type: 'text', value: fval, hasValue: fval.length > 0 });
        } else if (ftype === 1) {
          fields.push({ index: i, name: fname, type: 'hidden', hasValue: fval.length > 0 });
        } else if (ftype === 2) {
          fields.push({
            index: i,
            name: fname,
            type: 'boolean',
            value: fval === 'true' ? 'Yes' : 'No',
            hasValue: true,
          });
        } else if (ftype === 3) {
          fields.push({
            index: i,
            name: fname,
            type: 'linked',
            value: linkedFieldLabel(entry.get('linkedId')),
            hasValue: true,
          });
        } else {
          fields.push({ index: i, name: fname, type: 'unknown', hasValue: false });
        }
      }
    }

    let host = '';
    for (const u of uris) {
      const h = extractHost(u.uri);
      if (h) {
        host = h;
        break;
      }
    }

    return {
      id: cipher.id,
      name,
      username,
      host,
      uris,
      omittedUriCount: 0,
      notes,
      fields,
      hasPassword,
      hasTotp,
      hasPasskey,
      passwordRevisionDate,
      reprompt: protection.reprompt,
      viewPassword: protection.viewPassword,
      favorite: Boolean(cipher.favorite),
    };
  }

  // V1 item
  const name = (await decryptEncText(cipher.name, itemKey)) || '(Unnamed)';
  const notes = await decryptEncText(cipher.notes, itemKey);
  let username = '';
  const { uris, omittedUriCount } = await extractValidUris(cipher, itemKey, null, accountVersion);
  let hasPassword = false;
  let hasTotp = false;
  let hasPasskey = false;

  if (cipher.login) {
    username = await decryptEncText(cipher.login.username, itemKey);
    if (cipher.login.password) {
      const pw = await decryptEncText(cipher.login.password, itemKey);
      hasPassword = pw.length > 0;
    }
    if (cipher.login.totp) {
      const totp = await decryptEncText(cipher.login.totp, itemKey);
      hasTotp = totp.trim().length > 0;
    }
    hasPasskey =
      Array.isArray(cipher.login.fido2Credentials) && cipher.login.fido2Credentials.length > 0;
  }

  const passwordRevisionDate =
    validIsoDate(cipher.login?.passwordRevisionDate) ?? validIsoDate(cipher.passwordRevisionDate);

  const fields: LoginCustomFieldMeta[] = [];
  if (Array.isArray(cipher.fields)) {
    for (let i = 0; i < cipher.fields.length; i++) {
      const f = cipher.fields[i];
      if (!f || typeof f !== 'object') continue;
      const fname = await decryptEncText(f.name, itemKey);
      if (f.type === 0) {
        const fval = await decryptEncText(f.value, itemKey);
        fields.push({ index: i, name: fname, type: 'text', value: fval, hasValue: fval.length > 0 });
      } else if (f.type === 1) {
        const fval = f.value ? await decryptEncText(f.value, itemKey) : '';
        fields.push({ index: i, name: fname, type: 'hidden', hasValue: fval.length > 0 });
      } else if (f.type === 2) {
        const fval = await decryptEncText(f.value, itemKey);
        fields.push({
          index: i,
          name: fname,
          type: 'boolean',
          value: fval === 'true' ? 'Yes' : 'No',
          hasValue: true,
        });
      } else if (f.type === 3) {
        fields.push({
          index: i,
          name: fname,
          type: 'linked',
          value: linkedFieldLabel(f.linkedId),
          hasValue: true,
        });
      } else {
        fields.push({ index: i, name: fname, type: 'unknown', hasValue: false });
      }
    }
  }

  let host = '';
  for (const u of uris) {
    const h = extractHost(u.uri);
    if (h) {
      host = h;
      break;
    }
  }

  return {
    id: cipher.id,
    name,
    username,
    host,
    uris,
    omittedUriCount,
    notes,
    fields,
    hasPassword,
    hasTotp,
    hasPasskey,
    passwordRevisionDate,
    reprompt: protection.reprompt,
    viewPassword: protection.viewPassword,
    favorite: Boolean(cipher.favorite),
  };
}

export type SecretRevealTarget = { kind: 'password' } | { kind: 'field'; index: number };

/**
 * Decrypts ONLY the single requested secret (password OR one hidden custom field).
 * Never returns other fields or the TOTP key.
 */
export async function decryptLoginSecret(
  cipher: RawCipher,
  userKey: UnwrappedUserKey,
  target: SecretRevealTarget,
): Promise<string | null> {
  const itemKey = cipher.key ? await unwrapCipherKey(cipher.key, userKey) : userKey.rawKey;
  const v2 = await openV2Content(cipher, itemKey);

  if (v2) {
    if (target.kind === 'password') {
      const typeData = v2.get('typeData');
      if (!(typeData instanceof Map)) return null;
      const pw = getMapString(typeData, 'password');
      return pw.length > 0 ? pw : null;
    }
    const rawFields = v2.get('fields');
    if (!Array.isArray(rawFields) || target.index < 0 || target.index >= rawFields.length) {
      return null;
    }
    const entry = rawFields[target.index];
    if (!(entry instanceof Map) || entry.get('type') !== 1) return null;
    const val = getMapString(entry, 'value');
    return val.length > 0 ? val : null;
  }

  if (target.kind === 'password') {
    if (!cipher.login?.password) return null;
    const pw = await decryptEncText(cipher.login.password, itemKey);
    return pw.length > 0 ? pw : null;
  }

  if (!Array.isArray(cipher.fields) || target.index < 0 || target.index >= cipher.fields.length) {
    return null;
  }
  const f = cipher.fields[target.index];
  if (!f || f.type !== 1 || !f.value) return null;
  const val = await decryptEncText(f.value, itemKey);
  return val.length > 0 ? val : null;
}

export type CopyValueTarget =
  | { kind: 'username' }
  | { kind: 'password' }
  | { kind: 'field'; index: number }
  | { kind: 'uri'; index: number }
  | { kind: 'notes' };

/**
 * Decrypts ONLY the single requested login value for copying, preserving exact whitespace and scripts.
 * Never returns the TOTP key.
 */
export async function decryptLoginCopyValue(
  cipher: RawCipher,
  userKey: UnwrappedUserKey,
  target: CopyValueTarget,
  accountVersion: AccountVersion,
): Promise<string | null> {
  if (target.kind === 'password' || target.kind === 'field') {
    return decryptLoginSecret(cipher, userKey, target);
  }
  const itemKey = cipher.key ? await unwrapCipherKey(cipher.key, userKey) : userKey.rawKey;
  const v2 = await openV2Content(cipher, itemKey);

  if (target.kind === 'uri') {
    const { uris } = await extractValidUris(cipher, itemKey, v2, accountVersion);
    return target.index >= 0 && target.index < uris.length ? uris[target.index]!.uri : null;
  }

  if (v2) {
    if (target.kind === 'notes') {
      const notes = getMapString(v2, 'notes');
      return notes.length > 0 ? notes : null;
    }
    const typeData = v2.get('typeData');
    if (!(typeData instanceof Map)) return null;
    const user = getMapString(typeData, 'username');
    return user.length > 0 ? user : null;
  }

  if (target.kind === 'notes') {
    if (!cipher.notes) return null;
    const notes = await decryptEncText(cipher.notes, itemKey);
    return notes.length > 0 ? notes : null;
  }
  if (!cipher.login?.username) return null;
  const user = await decryptEncText(cipher.login.username, itemKey);
  return user.length > 0 ? user : null;
}

/**
 * Decrypts ONLY the 2FA TOTP secret strictly inside the background.
 * Never send the return value across extension messages.
 */
export async function decryptLoginTotpKey(
  cipher: RawCipher,
  userKey: UnwrappedUserKey,
): Promise<string | null> {
  const itemKey = cipher.key ? await unwrapCipherKey(cipher.key, userKey) : userKey.rawKey;
  const v2 = await openV2Content(cipher, itemKey);

  if (v2) {
    const typeData = v2.get('typeData');
    if (!(typeData instanceof Map)) return null;
    const totp = getMapString(typeData, 'totp').trim();
    return totp.length > 0 ? totp : null;
  }

  if (!cipher.login?.totp) return null;
  const totp = (await decryptEncText(cipher.login.totp, itemKey)).trim();
  return totp.length > 0 ? totp : null;
}
