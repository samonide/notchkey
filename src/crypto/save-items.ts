/**
 * Additive cipher payload builders & validators for Vaultwarden item types:
 *   - Type 2: Secure Note
 *   - Type 3: Credit Card (handles single-digit months & avoids Bitwarden #26067)
 *   - Type 4: Identity
 *
 * Strictly non-mutating, prototype-pollution-safe, preserves unknown top-level
 * and nested fields, `attachments`, and `fido2Credentials`.
 * Zero secret values (card number, CVV, SSN, etc.) are ever echoed in errors.
 */

type Json = Record<string, unknown>;

export type SupportedItemType = 2 | 3 | 4;

export type ItemValidationErrorReason =
  | 'wrong_type'
  | 'no_name'
  | 'invalid_input'
  | 'invalid_reprompt'
  | 'invalid_secure_note_type'
  | 'invalid_card_number'
  | 'invalid_exp_month'
  | 'invalid_exp_year'
  | 'invalid_cvv'
  | 'invalid_field';

export type CardWarning = 'luhn_check_failed';

export interface CipherFieldDraft {
  name?: string | null;
  value?: string | null;
  type?: number;
  linkedId?: number | null;
  [extra: string]: unknown;
}

export interface CommonCipherDraft {
  name?: string;
  notes?: string | null;
  folderId?: string | null;
  favorite?: boolean;
  reprompt?: 0 | 1 | boolean;
  fields?: CipherFieldDraft[];
}

export interface SecureNoteDraft extends CommonCipherDraft {
  secureNoteType?: number;
}

export interface CardDraft extends CommonCipherDraft {
  cardholderName?: string | null;
  brand?: string | null;
  number?: string | null;
  expMonth?: string | number | null;
  expYear?: string | number | null;
  code?: string | null;
}

export interface IdentityDraft extends CommonCipherDraft {
  title?: string | null;
  firstName?: string | null;
  middleName?: string | null;
  lastName?: string | null;
  address1?: string | null;
  address2?: string | null;
  address3?: string | null;
  city?: string | null;
  state?: string | null;
  postalCode?: string | null;
  country?: string | null;
  company?: string | null;
  email?: string | null;
  phone?: string | null;
  ssn?: string | null;
  username?: string | null;
  passportNumber?: string | null;
  licenseNumber?: string | null;
}

export interface SecureNoteCipherPayload extends Json {
  type: 2;
  name: string;
  notes: string | null;
  folderId: string | null;
  favorite: boolean;
  reprompt: 0 | 1;
  secureNote: Json & { type: number };
}

export interface CardCipherPayload extends Json {
  type: 3;
  name: string;
  notes: string | null;
  folderId: string | null;
  favorite: boolean;
  reprompt: 0 | 1;
  card: Json & {
    cardholderName: string | null;
    brand: string | null;
    number: string | null;
    expMonth: string | null;
    expYear: string | null;
    code: string | null;
  };
}

export interface IdentityCipherPayload extends Json {
  type: 4;
  name: string;
  notes: string | null;
  folderId: string | null;
  favorite: boolean;
  reprompt: 0 | 1;
  identity: Json & {
    title: string | null;
    firstName: string | null;
    middleName: string | null;
    lastName: string | null;
    address1: string | null;
    address2: string | null;
    address3: string | null;
    city: string | null;
    state: string | null;
    postalCode: string | null;
    country: string | null;
    company: string | null;
    email: string | null;
    phone: string | null;
    ssn: string | null;
    username: string | null;
    passportNumber: string | null;
    licenseNumber: string | null;
  };
}

export type BuildItemResult<T> =
  | { ok: true; payload: T; warnings?: CardWarning[] }
  | { ok: false; reason: ItemValidationErrorReason };

const IDENTITY_KEYS = [
  'title',
  'firstName',
  'middleName',
  'lastName',
  'address1',
  'address2',
  'address3',
  'city',
  'state',
  'postalCode',
  'country',
  'company',
  'email',
  'phone',
  'ssn',
  'username',
  'passportNumber',
  'licenseNumber',
] as const;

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
  if (Array.isArray(value)) {
    return value.map((item) => safeClone(item));
  }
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

function normalizeOptionalText(v: string | null | undefined): string | null {
  if (v === undefined || v === null) return null;
  return v === '' ? null : v;
}

function existingOptionalText(v: unknown): string | null {
  return typeof v === 'string' && v !== '' ? v : null;
}

function passesLuhn(digits: string): boolean {
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let digit = digits.charCodeAt(i) - 48;
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

/**
 * Normalizes and validates a card expiration month.
 * Maps "01".."09" and "1".."9" -> "1".."9", preserves "10".."12" verbatim
 * (never strips zeroes from October "10" — prevents Bitwarden #26067).
 */
export function normalizeExpMonth(
  value: string | number | null | undefined,
): { ok: true; value: string | null } | { ok: false; reason: 'invalid_exp_month' } {
  if (value === undefined || value === null) return { ok: true, value: null };
  let raw: string;
  if (typeof value === 'number') {
    if (!Number.isInteger(value)) return { ok: false, reason: 'invalid_exp_month' };
    raw = String(value);
  } else if (typeof value === 'string') {
    raw = value.trim();
    if (raw === '') return { ok: true, value: null };
  } else {
    return { ok: false, reason: 'invalid_exp_month' };
  }
  if (!/^\d{1,2}$/.test(raw)) return { ok: false, reason: 'invalid_exp_month' };
  const month = Number(raw);
  if (!Number.isInteger(month) || month < 1 || month > 12) {
    return { ok: false, reason: 'invalid_exp_month' };
  }
  return { ok: true, value: String(month) };
}

/**
 * Normalizes and validates a card expiration year.
 * Accepts 2-digit years (expanded to 20YY) and 4-digit years in 1970..2199.
 */
export function normalizeExpYear(
  value: string | number | null | undefined,
): { ok: true; value: string | null } | { ok: false; reason: 'invalid_exp_year' } {
  if (value === undefined || value === null) return { ok: true, value: null };
  let raw: string;
  if (typeof value === 'number') {
    if (!Number.isInteger(value)) return { ok: false, reason: 'invalid_exp_year' };
    raw = String(value);
  } else if (typeof value === 'string') {
    raw = value.trim();
    if (raw === '') return { ok: true, value: null };
  } else {
    return { ok: false, reason: 'invalid_exp_year' };
  }
  if (/^\d{2}$/.test(raw)) {
    return { ok: true, value: `20${raw}` };
  }
  if (!/^\d{4}$/.test(raw)) return { ok: false, reason: 'invalid_exp_year' };
  const year = Number(raw);
  if (!Number.isInteger(year) || year < 1970 || year > 2199) {
    return { ok: false, reason: 'invalid_exp_year' };
  }
  return { ok: true, value: raw };
}

function normalizeCardNumber(
  value: string | null | undefined,
):
  | { ok: true; value: string | null; luhnWarning: boolean }
  | { ok: false; reason: 'invalid_card_number' } {
  if (value === undefined || value === null) {
    return { ok: true, value: null, luhnWarning: false };
  }
  if (typeof value !== 'string') return { ok: false, reason: 'invalid_card_number' };
  const trimmed = value.trim();
  if (trimmed === '') return { ok: true, value: null, luhnWarning: false };
  const digits = trimmed.replace(/[\s-]+/g, '');
  if (!/^\d{8,19}$/.test(digits)) return { ok: false, reason: 'invalid_card_number' };
  return { ok: true, value: digits, luhnWarning: !passesLuhn(digits) };
}

function normalizeCvv(
  value: string | null | undefined,
): { ok: true; value: string | null } | { ok: false; reason: 'invalid_cvv' } {
  if (value === undefined || value === null) return { ok: true, value: null };
  if (typeof value !== 'string') return { ok: false, reason: 'invalid_cvv' };
  const trimmed = value.trim();
  if (trimmed === '') return { ok: true, value: null };
  if (!/^\d{3,4}$/.test(trimmed)) return { ok: false, reason: 'invalid_cvv' };
  return { ok: true, value: trimmed };
}

function buildCommonBase(
  expectedType: SupportedItemType,
  draft: CommonCipherDraft,
  existingCipher?: Record<string, unknown>,
): { ok: true; base: Json } | { ok: false; reason: ItemValidationErrorReason } {
  if (typeof draft !== 'object' || draft === null || Array.isArray(draft)) {
    return { ok: false, reason: 'invalid_input' };
  }

  let base: Json = {};
  if (existingCipher !== undefined) {
    if (!isPlainObject(existingCipher)) return { ok: false, reason: 'invalid_input' };
    if (existingCipher.type !== undefined && existingCipher.type !== expectedType) {
      return { ok: false, reason: 'wrong_type' };
    }
    base = safeClone(existingCipher) as Json;
  }

  let name: string;
  if (draft.name !== undefined) {
    if (typeof draft.name !== 'string' || draft.name.trim() === '') {
      return { ok: false, reason: 'no_name' };
    }
    name = draft.name;
  } else if (typeof base.name === 'string' && base.name.trim() !== '') {
    name = base.name;
  } else {
    return { ok: false, reason: 'no_name' };
  }

  let reprompt: 0 | 1;
  if (draft.reprompt !== undefined) {
    if (draft.reprompt === 0 || draft.reprompt === false) reprompt = 0;
    else if (draft.reprompt === 1 || draft.reprompt === true) reprompt = 1;
    else return { ok: false, reason: 'invalid_reprompt' };
  } else {
    reprompt = base.reprompt === 1 ? 1 : 0;
  }

  setSafe(base, 'type', expectedType);
  setSafe(base, 'name', name);
  setSafe(
    base,
    'notes',
    draft.notes !== undefined ? normalizeOptionalText(draft.notes) : existingOptionalText(base.notes),
  );
  setSafe(
    base,
    'folderId',
    draft.folderId !== undefined
      ? normalizeOptionalText(draft.folderId)
      : existingOptionalText(base.folderId),
  );
  setSafe(
    base,
    'favorite',
    draft.favorite !== undefined ? Boolean(draft.favorite) : Boolean(base.favorite ?? false),
  );
  setSafe(base, 'reprompt', reprompt);

  if (draft.fields !== undefined) {
    if (!Array.isArray(draft.fields)) return { ok: false, reason: 'invalid_field' };
    const nextFields: Json[] = [];
    for (const f of draft.fields) {
      if (!isPlainObject(f)) return { ok: false, reason: 'invalid_field' };
      const cloned = safeClone(f) as Json;
      setSafe(cloned, 'name', existingOptionalText(cloned.name));
      setSafe(cloned, 'value', existingOptionalText(cloned.value));
      setSafe(
        cloned,
        'type',
        typeof cloned.type === 'number' && Number.isInteger(cloned.type) ? cloned.type : 0,
      );
      if (cloned.linkedId !== undefined && cloned.linkedId !== null) {
        if (typeof cloned.linkedId !== 'number' || !Number.isInteger(cloned.linkedId)) {
          return { ok: false, reason: 'invalid_field' };
        }
      }
      nextFields.push(cloned);
    }
    setSafe(base, 'fields', nextFields);
  }

  return { ok: true, base };
}

/** Builds an additive Secure Note (type 2) cipher payload, preserving unknown fields/attachments. */
export function buildSecureNoteCipherPayload(
  draft: SecureNoteDraft,
  existingCipher?: Record<string, unknown>,
): BuildItemResult<SecureNoteCipherPayload> {
  const common = buildCommonBase(2, draft, existingCipher);
  if (!common.ok) return common;

  const existingNote = isPlainObject(common.base.secureNote)
    ? (safeClone(common.base.secureNote) as Json)
    : {};

  let noteType = 0;
  if (draft.secureNoteType !== undefined) {
    if (
      typeof draft.secureNoteType !== 'number' ||
      !Number.isInteger(draft.secureNoteType) ||
      draft.secureNoteType < 0
    ) {
      return { ok: false, reason: 'invalid_secure_note_type' };
    }
    noteType = draft.secureNoteType;
  } else if (
    typeof existingNote.type === 'number' &&
    Number.isInteger(existingNote.type) &&
    existingNote.type >= 0
  ) {
    noteType = existingNote.type;
  }

  setSafe(existingNote, 'type', noteType);
  setSafe(common.base, 'secureNote', existingNote);
  return { ok: true, payload: common.base as SecureNoteCipherPayload };
}

/** Builds an additive Credit Card (type 3) cipher payload with safe expiry/number/CVV validation. */
export function buildCardCipherPayload(
  draft: CardDraft,
  existingCipher?: Record<string, unknown>,
): BuildItemResult<CardCipherPayload> {
  const common = buildCommonBase(3, draft, existingCipher);
  if (!common.ok) return common;

  const card = isPlainObject(common.base.card)
    ? (safeClone(common.base.card) as Json)
    : {};
  const warnings: CardWarning[] = [];

  if (draft.cardholderName !== undefined) {
    setSafe(card, 'cardholderName', normalizeOptionalText(draft.cardholderName));
  } else {
    setSafe(card, 'cardholderName', existingOptionalText(card.cardholderName));
  }

  if (draft.brand !== undefined) {
    setSafe(card, 'brand', normalizeOptionalText(draft.brand));
  } else {
    setSafe(card, 'brand', existingOptionalText(card.brand));
  }

  if (draft.number !== undefined) {
    const num = normalizeCardNumber(draft.number);
    if (!num.ok) return num;
    setSafe(card, 'number', num.value);
    if (num.luhnWarning) warnings.push('luhn_check_failed');
  } else {
    setSafe(card, 'number', existingOptionalText(card.number));
  }

  if (draft.expMonth !== undefined) {
    const month = normalizeExpMonth(draft.expMonth);
    if (!month.ok) return month;
    setSafe(card, 'expMonth', month.value);
  } else {
    setSafe(card, 'expMonth', existingOptionalText(card.expMonth));
  }

  if (draft.expYear !== undefined) {
    const year = normalizeExpYear(draft.expYear);
    if (!year.ok) return year;
    setSafe(card, 'expYear', year.value);
  } else {
    setSafe(card, 'expYear', existingOptionalText(card.expYear));
  }

  if (draft.code !== undefined) {
    const cvv = normalizeCvv(draft.code);
    if (!cvv.ok) return cvv;
    setSafe(card, 'code', cvv.value);
  } else {
    setSafe(card, 'code', existingOptionalText(card.code));
  }

  setSafe(common.base, 'card', card);
  return warnings.length > 0
    ? { ok: true, payload: common.base as CardCipherPayload, warnings }
    : { ok: true, payload: common.base as CardCipherPayload };
}

/** Builds an additive Identity (type 4) cipher payload, preserving unknown fields/attachments. */
export function buildIdentityCipherPayload(
  draft: IdentityDraft,
  existingCipher?: Record<string, unknown>,
): BuildItemResult<IdentityCipherPayload> {
  const common = buildCommonBase(4, draft, existingCipher);
  if (!common.ok) return common;

  const identity = isPlainObject(common.base.identity)
    ? (safeClone(common.base.identity) as Json)
    : {};

  for (const key of IDENTITY_KEYS) {
    if (draft[key] !== undefined) {
      setSafe(identity, key, normalizeOptionalText(draft[key]));
    } else {
      setSafe(identity, key, existingOptionalText(identity[key]));
    }
  }

  setSafe(common.base, 'identity', identity);
  return { ok: true, payload: common.base as IdentityCipherPayload };
}
