/**
 * Pure crypto payload builders for editing and creating shared organization logins (T1 #8).
 *
 * Security invariants:
 * - Always encrypts with the organization key (never the personal `userKey`).
 * - Fails closed on missing organizationId, read-only collections, `edit === false`,
 *   deleted ciphers, invalid protection flags, or unknown sealed formats.
 * - Enforces `viewPassword === false` and collection `hidePasswords === true`:
 *   blocks password/TOTP modifications with fixed error code `'org_password_hidden'`,
 *   while allowing safe non-secret edits that preserve encrypted password/TOTP verbatim.
 * - Non-mutating, prototype-pollution-safe cloning preserving all unknown fields,
 *   `attachments`, `fido2Credentials`, and `collectionIds`.
 * - Zero secret plaintext in error messages.
 */

import { utf8ToBytes } from './bytes.js';
import { encryptV1 } from './enc-v1.js';
import type { StoredItem } from './save.js';
import {
  checkCipherProtection,
  unwrapCipherKey,
  type UnwrappedUserKey,
} from './vault.js';

type Json = Record<string, unknown>;

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export type OrgSaveErrorCode =
  | 'org_invalid_input'
  | 'org_id_required'
  | 'org_key_invalid'
  | 'org_collection_required'
  | 'org_collection_read_only'
  | 'org_not_login'
  | 'org_deleted'
  | 'org_cipher_read_only'
  | 'org_password_hidden'
  | 'org_no_name'
  | 'org_protection_invalid'
  | 'org_unknown_format'
  | 'org_unreadable';

/** Fixed non-secret error code only — never carries plaintext secrets or upstream errors. */
export class OrgSaveError extends Error {
  constructor(readonly code: OrgSaveErrorCode) {
    super(code);
    this.name = 'OrgSaveError';
  }
}

export interface OrgCollectionAccess {
  id: string;
  organizationId?: string | null;
  readOnly?: boolean | null;
  hidePasswords?: boolean | null;
  [extra: string]: unknown;
}

export interface EffectiveCipherAccess {
  editable: boolean;
  hidePasswords: boolean;
  writableCollectionIds: string[];
}

export type OrgCipherItem = StoredItem & {
  collectionIds?: string[] | null;
  [extra: string]: unknown;
};

export interface OrgUriDraft {
  uri: string;
  match?: number | null;
}

export interface OrgCreateCipherDraft {
  organizationId: string;
  collectionIds: string[];
  name: string;
  username?: string | null;
  password?: string | null;
  totp?: string | null;
  notes?: string | null;
  uris?: OrgUriDraft[];
  favorite?: boolean;
  reprompt?: 0 | 1;
}

export interface OrgEditCipherChanges {
  name?: string;
  username?: string | null;
  password?: string | null;
  totp?: string | null;
  notes?: string | null;
  uris?: OrgUriDraft[];
  favorite?: boolean;
  reprompt?: 0 | 1;
  collectionIds?: string[];
}

export interface OrgCreateCipherPayload {
  cipher: Json & { type: 1; organizationId: string };
  collectionIds: string[];
}

export type OrgEditCipherPayload = Json & {
  id: string;
  type: 1;
  organizationId: string;
  collectionIds: string[];
};

function isPlainRecord(value: unknown): value is Json {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Deep clone that drops prototype-pollution keys and never mutates the input. */
function safeClone<T>(value: T): T {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => safeClone(item)) as unknown as T;
  }
  const out: Json = {};
  for (const key of Object.keys(value as Json)) {
    if (FORBIDDEN_KEYS.has(key)) continue;
    Object.defineProperty(out, key, {
      value: safeClone((value as Json)[key]),
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return out as T;
}

function dedupeIds(ids: unknown): string[] {
  if (!Array.isArray(ids)) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of ids) {
    if (typeof raw !== 'string') continue;
    const id = raw.trim();
    if (!id || seen.has(id)) continue;
    seen.add(id);
    out.push(id);
  }
  return out;
}

function assertOrgKey(orgKey: UnwrappedUserKey): Uint8Array {
  if (
    !orgKey ||
    orgKey.version !== 1 ||
    !(orgKey.rawKey instanceof Uint8Array) ||
    orgKey.rawKey.length !== 64
  ) {
    throw new OrgSaveError('org_key_invalid');
  }
  return orgKey.rawKey;
}

async function encryptOptionalText(
  value: string | null | undefined,
  key64: Uint8Array,
): Promise<string | null> {
  if (value === undefined || value === null || value === '') return null;
  if (typeof value !== 'string') throw new OrgSaveError('org_invalid_input');
  return encryptV1(utf8ToBytes(value), key64);
}

async function encryptRequiredText(value: string, key64: Uint8Array): Promise<string> {
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new OrgSaveError('org_no_name');
  }
  return encryptV1(utf8ToBytes(value), key64);
}

function collectionBelongsToOrg(col: OrgCollectionAccess, orgId: string): boolean {
  if (col.organizationId === undefined || col.organizationId === null) return true;
  return col.organizationId === orgId;
}

function validateWritableCollectionIds(
  orgId: string,
  requestedIds: unknown,
  collections: readonly OrgCollectionAccess[],
): string[] {
  const ids = dedupeIds(requestedIds);
  if (ids.length === 0) {
    throw new OrgSaveError('org_collection_required');
  }
  const byId = new Map<string, OrgCollectionAccess>();
  for (const col of collections) {
    if (col && typeof col.id === 'string' && col.id.trim().length > 0 && collectionBelongsToOrg(col, orgId)) {
      byId.set(col.id.trim(), col);
    }
  }
  for (const id of ids) {
    const col = byId.get(id);
    if (!col || !isWritableCollection(col)) {
      throw new OrgSaveError('org_collection_read_only');
    }
  }
  return ids;
}

/** True only when a collection has a valid id and is not marked read-only. */
export function isWritableCollection(col: OrgCollectionAccess | null | undefined): boolean {
  return Boolean(col && typeof col.id === 'string' && col.id.trim().length > 0 && col.readOnly !== true);
}

/**
 * Computes effective edit and password-visibility rules for a shared organization cipher.
 * Fails closed when `organizationId` is absent, `edit === false`, `deletedDate` is set,
 * or no assigned collection is writable.
 */
export function getEffectiveCipherAccess(
  cipher: OrgCipherItem | null | undefined,
  collections: readonly OrgCollectionAccess[],
): EffectiveCipherAccess {
  if (!cipher || typeof cipher.organizationId !== 'string' || cipher.organizationId.trim().length === 0) {
    return { editable: false, hidePasswords: true, writableCollectionIds: [] };
  }
  const orgId = cipher.organizationId;
  const byId = new Map<string, OrgCollectionAccess>();
  for (const col of collections) {
    if (col && typeof col.id === 'string' && col.id.trim().length > 0 && collectionBelongsToOrg(col, orgId)) {
      byId.set(col.id.trim(), col);
    }
  }
  const assignedIds = dedupeIds(cipher.collectionIds);
  const writableCollectionIds: string[] = [];
  let collectionHidesPasswords = false;
  for (const id of assignedIds) {
    const col = byId.get(id);
    if (!col) continue;
    if (col.hidePasswords === true) {
      collectionHidesPasswords = true;
    }
    if (isWritableCollection(col)) {
      writableCollectionIds.push(col.id.trim());
    }
  }
  const cipherHidesPasswords =
    cipher.viewPassword === false ||
    (cipher.viewPassword !== undefined && cipher.viewPassword !== null && cipher.viewPassword !== true);
  const hidePasswords = cipherHidesPasswords || collectionHidesPasswords;
  const editable =
    cipher.edit !== false &&
    !cipher.deletedDate &&
    writableCollectionIds.length > 0;
  return { editable, hidePasswords, writableCollectionIds };
}

/**
 * Builds a Vaultwarden `/api/ciphers/create` payload for a new shared organization login.
 * All secret fields are encrypted strictly with `orgKey` (never the personal `userKey`).
 */
export async function buildOrgCreateCipherPayload(params: {
  draft: OrgCreateCipherDraft;
  orgKey: UnwrappedUserKey;
  collections: readonly OrgCollectionAccess[];
}): Promise<OrgCreateCipherPayload> {
  const { draft, orgKey, collections } = params;
  if (!draft || typeof draft !== 'object') {
    throw new OrgSaveError('org_invalid_input');
  }
  const orgId = typeof draft.organizationId === 'string' ? draft.organizationId.trim() : '';
  if (!orgId) {
    throw new OrgSaveError('org_id_required');
  }
  const key64 = assertOrgKey(orgKey);
  const collectionIds = validateWritableCollectionIds(orgId, draft.collectionIds, collections);
  const encName = await encryptRequiredText(draft.name, key64);
  const encNotes = await encryptOptionalText(draft.notes, key64);
  const encUser = await encryptOptionalText(draft.username, key64);
  const encPass = await encryptOptionalText(draft.password, key64);
  const encTotp = await encryptOptionalText(draft.totp, key64);

  const rawUris = draft.uris ?? [];
  if (!Array.isArray(rawUris)) throw new OrgSaveError('org_invalid_input');
  const uris: Array<{ uri: string; match: number | null }> = [];
  for (const row of rawUris) {
    if (!row || typeof row.uri !== 'string') throw new OrgSaveError('org_invalid_input');
    const trimmed = row.uri.trim();
    if (!trimmed) continue;
    const match =
      row.match === undefined || row.match === null
        ? null
        : typeof row.match === 'number' && Number.isInteger(row.match)
          ? row.match
          : null;
    uris.push({
      uri: await encryptV1(utf8ToBytes(trimmed), key64),
      match,
    });
  }

  const cipher: Json & { type: 1; organizationId: string } = {
    type: 1,
    organizationId: orgId,
    folderId: null,
    name: encName,
    notes: encNotes,
    favorite: Boolean(draft.favorite),
    reprompt: draft.reprompt === 1 ? 1 : 0,
    login: {
      username: encUser,
      password: encPass,
      totp: encTotp,
      uris,
    },
  };

  return { cipher, collectionIds };
}

/**
 * Builds an update payload for an existing shared organization login cipher.
 *
 * - Enforces `editable === true` (`'org_cipher_read_only'` otherwise).
 * - Enforces `hidePasswords` / `viewPassword === false`: throws `'org_password_hidden'` if
 *   caller tries to modify `password` or `totp`, while allowing safe metadata edits that
 *   preserve existing encrypted `login.password` and `login.totp` ciphertext verbatim.
 * - Preserves all unknown top-level/nested properties, `attachments`, `fido2Credentials`,
 *   and `collectionIds` without mutating inputs or polluting prototypes.
 */
export async function buildOrgEditCipherPayload(params: {
  cipher: OrgCipherItem;
  changes: OrgEditCipherChanges;
  orgKey: UnwrappedUserKey;
  collections: readonly OrgCollectionAccess[];
}): Promise<OrgEditCipherPayload> {
  const { cipher, changes, orgKey, collections } = params;
  if (!cipher || typeof cipher !== 'object' || !changes || typeof changes !== 'object') {
    throw new OrgSaveError('org_invalid_input');
  }
  if (cipher.type !== 1) throw new OrgSaveError('org_not_login');
  if (cipher.deletedDate) throw new OrgSaveError('org_deleted');
  if (typeof cipher.organizationId !== 'string' || cipher.organizationId.trim().length === 0) {
    throw new OrgSaveError('org_id_required');
  }
  if (!checkCipherProtection(cipher).ok) {
    throw new OrgSaveError('org_protection_invalid');
  }
  if (typeof cipher.data === 'string' || !isPlainRecord(cipher.login)) {
    throw new OrgSaveError('org_unknown_format');
  }
  const orgKey64 = assertOrgKey(orgKey);
  const access = getEffectiveCipherAccess(cipher, collections);
  if (!access.editable) {
    throw new OrgSaveError('org_cipher_read_only');
  }
  if (access.hidePasswords && (changes.password !== undefined || changes.totp !== undefined)) {
    throw new OrgSaveError('org_password_hidden');
  }

  let nextCollectionIds = dedupeIds(cipher.collectionIds);
  if (changes.collectionIds !== undefined) {
    nextCollectionIds = validateWritableCollectionIds(
      cipher.organizationId,
      changes.collectionIds,
      collections,
    );
  }

  let itemKey64 = orgKey64;
  if (cipher.key) {
    try {
      itemKey64 = await unwrapCipherKey(cipher.key, orgKey);
    } catch {
      throw new OrgSaveError('org_unreadable');
    }
  }

  const cloned = safeClone(cipher) as OrgEditCipherPayload;
  const login = (isPlainRecord(cloned.login) ? cloned.login : {}) as Json;

  if (changes.name !== undefined) {
    cloned.name = await encryptRequiredText(changes.name, itemKey64);
  }
  if (changes.notes !== undefined) {
    cloned.notes = await encryptOptionalText(changes.notes, itemKey64);
  }
  if (changes.favorite !== undefined) {
    cloned.favorite = Boolean(changes.favorite);
  }
  if (changes.reprompt !== undefined) {
    if (changes.reprompt !== 0 && changes.reprompt !== 1) {
      throw new OrgSaveError('org_invalid_input');
    }
    cloned.reprompt = changes.reprompt;
  }
  if (changes.username !== undefined) {
    login.username = await encryptOptionalText(changes.username, itemKey64);
  }
  if (changes.password !== undefined) {
    login.password = await encryptOptionalText(changes.password, itemKey64);
  }
  if (changes.totp !== undefined) {
    login.totp = await encryptOptionalText(changes.totp, itemKey64);
  }
  if (changes.uris !== undefined) {
    if (!Array.isArray(changes.uris)) throw new OrgSaveError('org_invalid_input');
    const nextUris: Array<{ uri: string; match: number | null }> = [];
    for (const row of changes.uris) {
      if (!row || typeof row.uri !== 'string') throw new OrgSaveError('org_invalid_input');
      const trimmed = row.uri.trim();
      if (!trimmed) continue;
      const match =
        row.match === undefined || row.match === null
          ? null
          : typeof row.match === 'number' && Number.isInteger(row.match)
            ? row.match
            : null;
      nextUris.push({
        uri: await encryptV1(utf8ToBytes(trimmed), itemKey64),
        match,
      });
    }
    login.uris = nextUris;
  }

  cloned.login = login;
  cloned.collectionIds = nextCollectionIds;
  return cloned;
}
