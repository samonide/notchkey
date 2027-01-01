// Pure encrypt/decrypt & additive CRUD payload helpers for Bitwarden cipher custom fields
// (type 0 Text, 1 Hidden, 2 Boolean, 3 Linked).
// Non-mutating, prototype-pollution-safe, zero plaintext secret echo in errors.

import { utf8ToBytes } from './bytes.js';
import { decryptV1String, encryptV1 } from './enc-v1.js';
import type { UnwrappedUserKey } from './vault.js';

export const FIELD_TYPE_TEXT = 0 as const;
export const FIELD_TYPE_HIDDEN = 1 as const;
export const FIELD_TYPE_BOOLEAN = 2 as const;
export const FIELD_TYPE_LINKED = 3 as const;

export type CustomFieldType =
  | typeof FIELD_TYPE_TEXT
  | typeof FIELD_TYPE_HIDDEN
  | typeof FIELD_TYPE_BOOLEAN
  | typeof FIELD_TYPE_LINKED;

export type CustomFieldErrorCode =
  | 'invalid_input'
  | 'invalid_field_type'
  | 'empty_name'
  | 'invalid_boolean_value'
  | 'invalid_linked_id'
  | 'unsupported_key_version'
  | 'decrypt_failed';

export class CustomFieldError extends Error {
  override readonly name = 'CustomFieldError';
  readonly code: CustomFieldErrorCode;

  constructor(code: CustomFieldErrorCode) {
    super(code);
    this.code = code;
  }
}

export interface PlainCustomField {
  name: string | null;
  value: string | null;
  type: CustomFieldType;
  linkedId?: number | null;
  [extra: string]: unknown;
}

export interface RawEncryptedCustomField {
  name?: string | null;
  value?: string | null;
  type: number;
  linkedId?: number | null;
  [extra: string]: unknown;
}

type Json = Record<string, unknown>;

const FORBIDDEN_KEYS: ReadonlySet<string> = new Set(['__proto__', 'constructor', 'prototype']);
const CORE_FIELD_KEYS: ReadonlySet<string> = new Set(['name', 'value', 'type', 'linkedId']);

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

function copyExtraKeys(src: Json, dest: Json): void {
  for (const key of Object.keys(src)) {
    if (FORBIDDEN_KEYS.has(key) || CORE_FIELD_KEYS.has(key)) continue;
    setSafe(dest, key, safeClone(src[key]));
  }
}

function assertValidFieldType(type: unknown): asserts type is CustomFieldType {
  if (typeof type !== 'number' || !Number.isInteger(type) || type < 0 || type > 3) {
    throw new CustomFieldError('invalid_field_type');
  }
}

function extractV1KeyBytes(key: Uint8Array | UnwrappedUserKey): Uint8Array {
  if (key instanceof Uint8Array) {
    if (key.length !== 64) throw new CustomFieldError('unsupported_key_version');
    return key;
  }
  if (key && key.version === 1 && key.rawKey instanceof Uint8Array && key.rawKey.length === 64) {
    return key.rawKey;
  }
  throw new CustomFieldError('unsupported_key_version');
}

/** Normalizes a type-2 Boolean custom field value to `'true'` or `'false'`. */
export function normalizeBooleanFieldValue(value: unknown): 'true' | 'false' {
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (typeof value === 'string') {
    const norm = value.trim().toLowerCase();
    if (norm === 'true') return 'true';
    if (norm === 'false') return 'false';
  }
  throw new CustomFieldError('invalid_boolean_value');
}

/**
 * Encrypts a single custom field using a V1 64-byte item/user key.
 * Preserves `linkedId` (type 3) and unknown extra properties without mutation.
 * Never echoes field names or values (especially Hidden type 1) in errors.
 */
export async function encryptCustomField(
  field: PlainCustomField,
  key: Uint8Array | UnwrappedUserKey,
  options?: { allowNullName?: boolean },
): Promise<RawEncryptedCustomField> {
  if (!isPlainObject(field)) throw new CustomFieldError('invalid_input');
  assertValidFieldType(field.type);
  const rawKey = extractV1KeyBytes(key);

  let plainName: string | null;
  if (field.name === null || field.name === undefined) {
    if (!options?.allowNullName) throw new CustomFieldError('empty_name');
    plainName = null;
  } else if (typeof field.name === 'string') {
    if (field.name.trim().length === 0) throw new CustomFieldError('empty_name');
    plainName = field.name;
  } else {
    throw new CustomFieldError('invalid_input');
  }

  let plainValue: string | null;
  if (field.type === FIELD_TYPE_BOOLEAN) {
    plainValue = normalizeBooleanFieldValue(field.value);
  } else if (field.type === FIELD_TYPE_LINKED) {
    if (field.linkedId !== undefined && field.linkedId !== null) {
      if (typeof field.linkedId !== 'number' || !Number.isInteger(field.linkedId) || field.linkedId < 0) {
        throw new CustomFieldError('invalid_linked_id');
      }
    }
    if (field.value === undefined || field.value === null) {
      plainValue = null;
    } else if (typeof field.value === 'string') {
      plainValue = field.value;
    } else {
      throw new CustomFieldError('invalid_input');
    }
  } else {
    if (field.value === undefined || field.value === null) {
      plainValue = null;
    } else if (typeof field.value === 'string') {
      plainValue = field.value;
    } else {
      throw new CustomFieldError('invalid_input');
    }
  }

  const encName = plainName === null ? null : await encryptV1(utf8ToBytes(plainName), rawKey);
  const encValue = plainValue === null ? null : await encryptV1(utf8ToBytes(plainValue), rawKey);

  const out: RawEncryptedCustomField = {
    type: field.type,
    name: encName,
    value: encValue,
  };
  if (Object.prototype.hasOwnProperty.call(field, 'linkedId')) {
    if (field.linkedId !== null && field.linkedId !== undefined) {
      if (typeof field.linkedId !== 'number' || !Number.isInteger(field.linkedId) || field.linkedId < 0) {
        throw new CustomFieldError('invalid_linked_id');
      }
    }
    out.linkedId = field.linkedId ?? null;
  }
  copyExtraKeys(field, out);
  return out;
}

/**
 * Decrypts a single V1-encrypted custom field while preserving `linkedId` and unknown properties.
 * Never echoes ciphertext or hidden values in errors.
 */
export async function decryptCustomField(
  raw: RawEncryptedCustomField,
  key: Uint8Array | UnwrappedUserKey,
): Promise<PlainCustomField> {
  if (!isPlainObject(raw)) throw new CustomFieldError('invalid_input');
  assertValidFieldType(raw.type);
  const rawKey = extractV1KeyBytes(key);

  let name: string | null = null;
  let value: string | null = null;
  try {
    if (raw.name !== undefined && raw.name !== null) {
      if (typeof raw.name !== 'string') throw new CustomFieldError('invalid_input');
      name = await decryptV1String(raw.name, rawKey);
    }
    if (raw.value !== undefined && raw.value !== null) {
      if (typeof raw.value !== 'string') throw new CustomFieldError('invalid_input');
      value = await decryptV1String(raw.value, rawKey);
    }
  } catch (err) {
    if (err instanceof CustomFieldError) throw err;
    throw new CustomFieldError('decrypt_failed');
  }

  const out: PlainCustomField = {
    type: raw.type,
    name,
    value,
  };
  if (Object.prototype.hasOwnProperty.call(raw, 'linkedId')) {
    if (raw.linkedId !== null && raw.linkedId !== undefined) {
      if (typeof raw.linkedId !== 'number' || !Number.isInteger(raw.linkedId) || raw.linkedId < 0) {
        throw new CustomFieldError('invalid_linked_id');
      }
    }
    out.linkedId = raw.linkedId ?? null;
  }
  copyExtraKeys(raw, out);
  return out;
}

/**
 * Returns a non-mutating, prototype-pollution-safe copy of `rawCipher` with `fields`
 * replaced by validated clones. Preserves ALL unknown top-level/nested cipher fields,
 * `attachments`, and `fido2Credentials` verbatim.
 */
export function buildCipherCustomFieldsPatch(
  rawCipher: Record<string, unknown>,
  fields: readonly RawEncryptedCustomField[],
): Record<string, unknown> {
  if (!isPlainObject(rawCipher) || !Array.isArray(fields)) {
    throw new CustomFieldError('invalid_input');
  }
  const clonedFields = fields.map((f) => {
    if (!isPlainObject(f)) throw new CustomFieldError('invalid_input');
    assertValidFieldType(f.type);
    return safeClone(f) as RawEncryptedCustomField;
  });
  const out = safeClone(rawCipher) as Json;
  setSafe(out, 'fields', clonedFields);
  return out;
}
