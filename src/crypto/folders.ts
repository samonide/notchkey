// Crypto & pure payload helpers for Folders, Favourites, and Trash (T1 #6).
// Zero plaintext or key echo in errors; non-mutating and prototype-pollution-safe.

import { utf8ToBytes } from './bytes.js';
import { decryptV1String, encryptV1 } from './enc-v1.js';
import type { UnwrappedUserKey } from './vault.js';

export const MAX_FOLDER_NAME_LENGTH = 256;
const MAX_FOLDER_ID_LENGTH = 128;

export type FolderErrorCode =
  | 'empty_name'
  | 'name_too_long'
  | 'invalid_input'
  | 'invalid_folder_id'
  | 'unsupported_key_version'
  | 'decrypt_failed';

export class FolderError extends Error {
  override readonly name = 'FolderError';
  readonly code: FolderErrorCode;

  constructor(code: FolderErrorCode) {
    super(code);
    this.code = code;
  }
}

type Json = Record<string, unknown>;

const FORBIDDEN_KEYS: ReadonlySet<string> = new Set(['__proto__', 'constructor', 'prototype']);

const isPlainObject = (v: unknown): v is Json =>
  typeof v === 'object' && v !== null && !Array.isArray(v);

function setSafe(target: Json, key: string, value: unknown): void {
  if (FORBIDDEN_KEYS.has(key)) return;
  Object.defineProperty(target, key, {
    value,
    enumerable: true,
    writable: true,
    configurable: true,
  });
}

function safeClone(value: unknown): unknown {
  if (Array.isArray(value)) return value.map((item) => safeClone(item));
  if (isPlainObject(value)) {
    const out: Json = {};
    for (const key of Object.keys(value)) {
      if (FORBIDDEN_KEYS.has(key)) continue;
      setSafe(out, key, safeClone(value[key]));
    }
    return out;
  }
  return value;
}

function assertV1UserKey(userKey: UnwrappedUserKey): void {
  if (!userKey || userKey.version !== 1 || !(userKey.rawKey instanceof Uint8Array) || userKey.rawKey.length !== 64) {
    throw new FolderError('unsupported_key_version');
  }
}

/** Encrypts a trimmed folder name using the account's V1 symmetric user key. */
export async function encryptFolderName(name: string, userKey: UnwrappedUserKey): Promise<string> {
  if (typeof name !== 'string') throw new FolderError('invalid_input');
  const trimmed = name.trim();
  if (trimmed.length === 0) throw new FolderError('empty_name');
  if (trimmed.length > MAX_FOLDER_NAME_LENGTH) throw new FolderError('name_too_long');
  assertV1UserKey(userKey);
  return encryptV1(utf8ToBytes(trimmed), userKey.rawKey);
}

/** Decrypts a folder name encrypted with the account's V1 symmetric user key. */
export async function decryptFolderName(cipherString: string, userKey: UnwrappedUserKey): Promise<string> {
  if (typeof cipherString !== 'string' || cipherString.length === 0) {
    throw new FolderError('invalid_input');
  }
  assertV1UserKey(userKey);
  try {
    return await decryptV1String(cipherString, userKey.rawKey);
  } catch {
    throw new FolderError('decrypt_failed');
  }
}

export interface CipherOrgMetaPatch {
  favorite?: boolean;
  folderId?: string | null;
}

/**
 * Returns a non-mutating, prototype-pollution-safe copy of `raw` with only
 * `favorite` / `folderId` patched. Preserves all unknown fields, `attachments`,
 * `fido2Credentials`, and `login`/`card`/`secureNote`/`identity` verbatim.
 */
export function buildCipherOrgMetaPatch(raw: Record<string, unknown>, patch: CipherOrgMetaPatch): Record<string, unknown> {
  if (!isPlainObject(raw) || !isPlainObject(patch)) {
    throw new FolderError('invalid_input');
  }
  const hasFav = Object.prototype.hasOwnProperty.call(patch, 'favorite') && patch.favorite !== undefined;
  const hasFolder = Object.prototype.hasOwnProperty.call(patch, 'folderId') && patch.folderId !== undefined;

  if (hasFav && typeof patch.favorite !== 'boolean') {
    throw new FolderError('invalid_input');
  }
  if (hasFolder && patch.folderId !== null) {
    if (
      typeof patch.folderId !== 'string' ||
      patch.folderId.length === 0 ||
      patch.folderId.length > MAX_FOLDER_ID_LENGTH ||
      patch.folderId.trim() !== patch.folderId
    ) {
      throw new FolderError('invalid_folder_id');
    }
  }

  const out = safeClone(raw) as Json;
  if (hasFav) setSafe(out, 'favorite', patch.favorite);
  if (hasFolder) setSafe(out, 'folderId', patch.folderId);
  return out;
}

/** True when a cipher carries a non-empty `deletedDate`. */
export function isTrashedCipher(item: { deletedDate?: string | null }): boolean {
  return typeof item.deletedDate === 'string' && item.deletedDate.trim().length > 0;
}

/** Splits ciphers into active and trashed arrays without mutating input or order. */
export function partitionByTrash<T extends { deletedDate?: string | null }>(
  items: readonly T[],
): { active: T[]; trashed: T[] } {
  const active: T[] = [];
  const trashed: T[] = [];
  for (const item of items) {
    if (isTrashedCipher(item)) trashed.push(item);
    else active.push(item);
  }
  return { active, trashed };
}
