/**
 * Pure, DOM-independent classifier and fill planner for:
 *   - T2 #1: Click-only Card & Identity autofill
 *   - F8: Email vs Username fill choice helper
 *
 * Security invariants:
 * - Zero browser globals required (safe for offline tests and content/fill reuse).
 * - Strictly refuses hidden, display:none, visibility:hidden, aria-hidden, disabled,
 *   readonly, inert, cross-origin iframe, search, CAPTCHA, honeypot, and password fields
 *   (except `type="password"` with explicit `autocomplete="cc-csc"` for CVV).
 * - CVV (`cc-csc`) is skipped unless `includeCvv: true` is explicitly passed on user click.
 * - Government IDs (`ssn`, `passportNumber`, `licenseNumber`) are skipped unless
 *   `includeSensitiveGovIds: true` is explicitly passed on user click.
 * - Zero plaintext secret values inside metadata, diagnostics, or skip reasons.
 */

export interface SelectOptionDescriptor {
  value: string;
  label?: string;
  disabled?: boolean;
}

export interface FormFieldDescriptor {
  fieldId: string;
  tagName: string;
  inputType?: string;
  autocomplete?: string;
  name?: string;
  id?: string;
  placeholder?: string;
  ariaLabel?: string;
  label?: string;
  maxLength?: number;
  display?: string;
  visibility?: string;
  disabled?: boolean;
  readOnly?: boolean;
  hidden?: boolean;
  ariaHidden?: boolean;
  inert?: boolean;
  inCrossOriginIframe?: boolean;
  hasCaptchaWrapper?: boolean;
  isHoneypot?: boolean;
  options?: readonly SelectOptionDescriptor[];
}

export type FieldIneligibleReason =
  | 'unsupported_tag'
  | 'unsupported_type'
  | 'hidden'
  | 'display_none'
  | 'visibility_hidden'
  | 'aria_hidden'
  | 'disabled'
  | 'readonly'
  | 'inert'
  | 'cross_origin_iframe'
  | 'password_type'
  | 'search_type'
  | 'captcha'
  | 'honeypot';

export type FieldEligibilityResult =
  | { eligible: true }
  | { eligible: false; reason: FieldIneligibleReason };

export type CardFieldKind =
  | 'cc-name'
  | 'cc-number'
  | 'cc-exp'
  | 'cc-exp-month'
  | 'cc-exp-year'
  | 'cc-csc'
  | 'cc-type';

export type IdentityFieldKind =
  | 'title'
  | 'firstName'
  | 'middleName'
  | 'lastName'
  | 'fullName'
  | 'username'
  | 'company'
  | 'email'
  | 'phone'
  | 'address1'
  | 'address2'
  | 'address3'
  | 'city'
  | 'state'
  | 'postalCode'
  | 'country'
  | 'ssn'
  | 'passportNumber'
  | 'licenseNumber';

export interface CardFillData {
  cardholderName?: string | null;
  number?: string | null;
  expMonth?: string | number | null;
  expYear?: string | number | null;
  code?: string | null;
  brand?: string | null;
}

export interface CardFillOptions {
  /** Must be explicitly true (user click opt-in) to fill CVV/CSC fields. */
  includeCvv?: boolean;
}

export interface IdentityFillData {
  title?: string | null;
  firstName?: string | null;
  middleName?: string | null;
  lastName?: string | null;
  fullName?: string | null;
  username?: string | null;
  company?: string | null;
  email?: string | null;
  phone?: string | null;
  address1?: string | null;
  address2?: string | null;
  address3?: string | null;
  city?: string | null;
  state?: string | null;
  postalCode?: string | null;
  country?: string | null;
  ssn?: string | null;
  passportNumber?: string | null;
  licenseNumber?: string | null;
}

export interface IdentityFillOptions {
  /** Must be explicitly true (user click opt-in) to fill SSN, passport, or license fields. */
  includeSensitiveGovIds?: boolean;
}

export interface PlannedFillAction<K extends string = string> {
  fieldId: string;
  kind: K;
  target: 'input' | 'select';
  value: string;
  /** For `<select>`, the exact matching option index. */
  optionIndex?: number;
}

export type FillSkipReason =
  | FieldIneligibleReason
  | 'unclassified'
  | 'missing_value'
  | 'cvv_opt_in_required'
  | 'sensitive_gov_id_opt_in_required'
  | 'option_not_found'
  | 'invalid_expiry';

export interface FillPlanResult<K extends string> {
  actions: PlannedFillAction<K>[];
  skipped: Array<{ fieldId: string; reason: FillSkipReason }>;
}

const DISALLOWED_INPUT_TYPES = new Set([
  'hidden',
  'search',
  'submit',
  'button',
  'reset',
  'checkbox',
  'radio',
  'file',
  'image',
  'range',
  'color',
]);

const CAPTCHA_RE = /captcha|g-recaptcha|h-captcha|cf-turnstile|turnstile/i;
const HONEYPOT_RE = /honeypot|honey-pot|botcheck|bot-trap|website_url_hp/i;
const OTP_RE =
  /(?:^|[^a-z0-9])(?:otp|2fa|mfa|totp)(?:$|[^a-z0-9])|one.?time|auth.?code|passcode/i;
const EMAIL_VALUE_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

const MONTH_NAMES = [
  'january',
  'february',
  'march',
  'april',
  'may',
  'june',
  'july',
  'august',
  'september',
  'october',
  'november',
  'december',
] as const;

const MONTH_ABBRS = [
  'jan',
  'feb',
  'mar',
  'apr',
  'may',
  'jun',
  'jul',
  'aug',
  'sep',
  'oct',
  'nov',
  'dec',
] as const;

const SENSITIVE_GOV_ID_KINDS = new Set<IdentityFieldKind>([
  'ssn',
  'passportNumber',
  'licenseNumber',
]);

function getAutocompleteTokens(raw: string | undefined): string[] {
  if (!raw) return [];
  return raw
    .toLowerCase()
    .split(/\s+/)
    .filter((t) => t.length > 0 && t !== 'billing' && t !== 'shipping' && !t.startsWith('section-'));
}

function getFieldText(field: FormFieldDescriptor): string {
  return [field.name, field.id, field.placeholder, field.ariaLabel, field.label]
    .filter((s): s is string => typeof s === 'string' && s.length > 0)
    .join(' ');
}

function getNormalizedFieldText(field: FormFieldDescriptor): string {
  return getFieldText(field).replace(/[_-]+/g, ' ');
}

function getIdentText(field: FormFieldDescriptor): string {
  return [field.name, field.id].filter((s): s is string => typeof s === 'string' && s.length > 0).join(' ');
}

/** Strict fail-closed eligibility gate shared across card, identity, and identifier classifiers. */
export function checkFieldEligibility(
  field: FormFieldDescriptor,
  opts: { allowPasswordForCvv?: boolean } = {},
): FieldEligibilityResult {
  const tag = (field.tagName || '').toLowerCase();
  if (tag !== 'input' && tag !== 'select') {
    return { eligible: false, reason: 'unsupported_tag' };
  }
  if (field.inCrossOriginIframe) return { eligible: false, reason: 'cross_origin_iframe' };
  if (field.hidden) return { eligible: false, reason: 'hidden' };
  if ((field.display || '').toLowerCase() === 'none') {
    return { eligible: false, reason: 'display_none' };
  }
  if ((field.visibility || '').toLowerCase() === 'hidden') {
    return { eligible: false, reason: 'visibility_hidden' };
  }
  if (field.ariaHidden) return { eligible: false, reason: 'aria_hidden' };
  if (field.disabled) return { eligible: false, reason: 'disabled' };
  if (field.readOnly) return { eligible: false, reason: 'readonly' };
  if (field.inert) return { eligible: false, reason: 'inert' };

  const type = (field.inputType || (tag === 'input' ? 'text' : '')).toLowerCase();
  if (tag === 'input') {
    if (type === 'hidden') return { eligible: false, reason: 'hidden' };
    if (type === 'search') return { eligible: false, reason: 'search_type' };
    if (DISALLOWED_INPUT_TYPES.has(type)) return { eligible: false, reason: 'unsupported_type' };
    if (type === 'password') {
      const tokens = getAutocompleteTokens(field.autocomplete);
      if (!(opts.allowPasswordForCvv && tokens.includes('cc-csc'))) {
        return { eligible: false, reason: 'password_type' };
      }
    }
  }

  if (field.hasCaptchaWrapper || CAPTCHA_RE.test(getFieldText(field))) {
    return { eligible: false, reason: 'captcha' };
  }
  if (field.isHoneypot || HONEYPOT_RE.test(getIdentText(field))) {
    return { eligible: false, reason: 'honeypot' };
  }

  return { eligible: true };
}

/** Normalizes a month string/number to integer 1..12 without leading-zero or October bugs. */
export function normalizeExpMonth(raw: string | number | null | undefined): number | null {
  if (raw === null || raw === undefined) return null;
  const s = String(raw).trim();
  if (!/^\d{1,2}$/.test(s)) return null;
  const n = Number.parseInt(s, 10);
  return n >= 1 && n <= 12 ? n : null;
}

/** Normalizes a 2-digit or 4-digit expiration year. */
export function normalizeExpYear(
  raw: string | number | null | undefined,
): { full: string; short: string } | null {
  if (raw === null || raw === undefined) return null;
  const s = String(raw).trim();
  if (/^\d{4}$/.test(s)) {
    return { full: s, short: s.slice(-2) };
  }
  if (/^\d{2}$/.test(s)) {
    return { full: `20${s}`, short: s };
  }
  return null;
}

/** Formats combined card expiration string based on input type, maxlength, and placeholder. */
export function formatCardExpiry(
  rawMonth: string | number | null | undefined,
  rawYear: string | number | null | undefined,
  field: Pick<FormFieldDescriptor, 'inputType' | 'maxLength' | 'placeholder'>,
): string | null {
  const month = normalizeExpMonth(rawMonth);
  const year = normalizeExpYear(rawYear);
  if (month === null || year === null) return null;
  const mm = String(month).padStart(2, '0');
  const type = (field.inputType || '').toLowerCase();
  const placeholder = (field.placeholder || '').toLowerCase();
  const maxLen = field.maxLength;

  if (type === 'month') {
    return `${year.full}-${mm}`;
  }
  if (/\byyyy\s*-\s*mm\b/.test(placeholder)) {
    return `${year.full}-${mm}`;
  }
  if (maxLen === 4) {
    return `${mm}${year.short}`;
  }
  if (maxLen === 5) {
    return `${mm}/${year.short}`;
  }
  if (maxLen === 7 || /\byyyy\b/.test(placeholder)) {
    return `${mm}/${year.full}`;
  }
  return `${mm}/${year.short}`;
}

/** Matches a `<select>` month option accurately (no substring collision between "1" and "10"). */
export function matchMonthSelectOption(
  options: readonly SelectOptionDescriptor[],
  rawMonth: string | number | null | undefined,
): { index: number; value: string } | null {
  const month = normalizeExpMonth(rawMonth);
  if (month === null) return null;
  const unpadded = String(month);
  const padded = unpadded.padStart(2, '0');
  const fullName = MONTH_NAMES[month - 1]!;
  const abbr = MONTH_ABBRS[month - 1]!;

  for (let i = 0; i < options.length; i++) {
    const opt = options[i]!;
    if (opt.disabled) continue;
    const val = opt.value.trim();
    const lbl = (opt.label ?? '').trim().toLowerCase();
    if (val === unpadded || val === padded) {
      return { index: i, value: opt.value };
    }
    const valLower = val.toLowerCase();
    if (valLower === fullName || valLower === abbr || lbl === fullName || lbl === abbr) {
      return { index: i, value: opt.value };
    }
    if (new RegExp(`^0?${month}\\b`).test(lbl)) {
      return { index: i, value: opt.value };
    }
  }
  return null;
}

/** Matches a `<select>` year option by exact 4-digit or 2-digit year. */
export function matchYearSelectOption(
  options: readonly SelectOptionDescriptor[],
  rawYear: string | number | null | undefined,
): { index: number; value: string } | null {
  const year = normalizeExpYear(rawYear);
  if (year === null) return null;
  for (let i = 0; i < options.length; i++) {
    const opt = options[i]!;
    if (opt.disabled) continue;
    const val = opt.value.trim();
    const lbl = (opt.label ?? '').trim();
    if (val === year.full || val === year.short || lbl === year.full || lbl === year.short) {
      return { index: i, value: opt.value };
    }
  }
  return null;
}

function matchTextSelectOption(
  options: readonly SelectOptionDescriptor[],
  rawValue: string,
): { index: number; value: string } | null {
  const target = rawValue.trim().toLowerCase();
  if (!target) return null;
  for (let i = 0; i < options.length; i++) {
    const opt = options[i]!;
    if (opt.disabled) continue;
    if (opt.value.trim().toLowerCase() === target || (opt.label ?? '').trim().toLowerCase() === target) {
      return { index: i, value: opt.value };
    }
  }
  return null;
}

const CARD_AUTOCOMPLETE_MAP: Record<string, CardFieldKind> = {
  'cc-name': 'cc-name',
  'cc-given-name': 'cc-name',
  'cc-family-name': 'cc-name',
  'cc-number': 'cc-number',
  'cc-exp': 'cc-exp',
  'cc-exp-month': 'cc-exp-month',
  'cc-exp-year': 'cc-exp-year',
  'cc-csc': 'cc-csc',
  'cc-type': 'cc-type',
};

/** Classifies a payment card field: explicit `autocomplete` first, conservative heuristics second. */
export function classifyCardField(
  field: FormFieldDescriptor,
): { eligible: true; kind: CardFieldKind } | { eligible: false; reason: FieldIneligibleReason | 'unclassified' } {
  const elig = checkFieldEligibility(field, { allowPasswordForCvv: true });
  if (!elig.eligible) return elig;

  const tokens = getAutocompleteTokens(field.autocomplete);
  for (const tok of tokens) {
    const mapped = CARD_AUTOCOMPLETE_MAP[tok];
    if (mapped) return { eligible: true, kind: mapped };
  }

  // Never heuristically classify a password input as a CVV or card field.
  if ((field.inputType || '').toLowerCase() === 'password') {
    return { eligible: false, reason: 'password_type' };
  }

  const text = getNormalizedFieldText(field);
  if (/\b(?:cvv|cvc|csc|security\s*code|card\s*code)\b/i.test(text)) {
    return { eligible: true, kind: 'cc-csc' };
  }
  if (/\b(?:card\s*(?:num(?:ber)?|no)|cc[-_\s]?num(?:ber)?)\b/i.test(text)) {
    return { eligible: true, kind: 'cc-number' };
  }
  if (/\b(?:card\s*holder|name\s*on\s*card|cc[-_\s]?name)\b/i.test(text)) {
    return { eligible: true, kind: 'cc-name' };
  }
  if (/\b(?:exp(?:iry|iration)?\s*month|cc[-_\s]?exp[-_\s]?month|exp[-_\s]?mm)\b/i.test(text)) {
    return { eligible: true, kind: 'cc-exp-month' };
  }
  if (/\b(?:exp(?:iry|iration)?\s*year|cc[-_\s]?exp[-_\s]?year|exp[-_\s]?yy(?:yy)?)\b/i.test(text)) {
    return { eligible: true, kind: 'cc-exp-year' };
  }
  if (/\b(?:exp(?:iry|iration)?(?:\s*date)?|mm\s*\/\s*yy(?:yy)?|cc[-_\s]?exp)\b/i.test(text)) {
    return { eligible: true, kind: 'cc-exp' };
  }
  if (/\b(?:card\s*type|card\s*brand|cc[-_\s]?type)\b/i.test(text)) {
    return { eligible: true, kind: 'cc-type' };
  }
  return { eligible: false, reason: 'unclassified' };
}

/** Plans click-only payment card fills; skips CVV unless `opts.includeCvv === true`. */
export function planCardFill(
  fields: readonly FormFieldDescriptor[],
  data: CardFillData,
  opts: CardFillOptions = {},
): FillPlanResult<CardFieldKind> {
  const actions: PlannedFillAction<CardFieldKind>[] = [];
  const skipped: Array<{ fieldId: string; reason: FillSkipReason }> = [];
  const includeCvv = opts.includeCvv === true;

  for (const field of fields) {
    const cls = classifyCardField(field);
    if (!cls.eligible) {
      skipped.push({ fieldId: field.fieldId, reason: cls.reason });
      continue;
    }
    const { kind } = cls;
    const isSelect = field.tagName.toLowerCase() === 'select';

    if (kind === 'cc-csc') {
      if (!includeCvv) {
        skipped.push({ fieldId: field.fieldId, reason: 'cvv_opt_in_required' });
        continue;
      }
      const val = typeof data.code === 'string' ? data.code.trim() : '';
      if (!val) {
        skipped.push({ fieldId: field.fieldId, reason: 'missing_value' });
        continue;
      }
      actions.push({ fieldId: field.fieldId, kind, target: 'input', value: val });
      continue;
    }

    if (kind === 'cc-exp') {
      const formatted = formatCardExpiry(data.expMonth, data.expYear, field);
      if (!formatted) {
        skipped.push({ fieldId: field.fieldId, reason: 'invalid_expiry' });
        continue;
      }
      actions.push({ fieldId: field.fieldId, kind, target: 'input', value: formatted });
      continue;
    }

    if (kind === 'cc-exp-month') {
      const month = normalizeExpMonth(data.expMonth);
      if (month === null) {
        skipped.push({ fieldId: field.fieldId, reason: 'invalid_expiry' });
        continue;
      }
      if (isSelect) {
        const matched = matchMonthSelectOption(field.options ?? [], month);
        if (!matched) {
          skipped.push({ fieldId: field.fieldId, reason: 'option_not_found' });
          continue;
        }
        actions.push({
          fieldId: field.fieldId,
          kind,
          target: 'select',
          value: matched.value,
          optionIndex: matched.index,
        });
      } else {
        actions.push({
          fieldId: field.fieldId,
          kind,
          target: 'input',
          value: String(month).padStart(2, '0'),
        });
      }
      continue;
    }

    if (kind === 'cc-exp-year') {
      const year = normalizeExpYear(data.expYear);
      if (!year) {
        skipped.push({ fieldId: field.fieldId, reason: 'invalid_expiry' });
        continue;
      }
      if (isSelect) {
        const matched = matchYearSelectOption(field.options ?? [], year.full);
        if (!matched) {
          skipped.push({ fieldId: field.fieldId, reason: 'option_not_found' });
          continue;
        }
        actions.push({
          fieldId: field.fieldId,
          kind,
          target: 'select',
          value: matched.value,
          optionIndex: matched.index,
        });
      } else {
        const val = field.maxLength === 2 ? year.short : year.full;
        actions.push({ fieldId: field.fieldId, kind, target: 'input', value: val });
      }
      continue;
    }

    let rawVal = '';
    if (kind === 'cc-name') rawVal = (data.cardholderName ?? '').trim();
    else if (kind === 'cc-number') rawVal = (data.number ?? '').replace(/\D+/g, '');
    else if (kind === 'cc-type') rawVal = (data.brand ?? '').trim();

    if (!rawVal) {
      skipped.push({ fieldId: field.fieldId, reason: 'missing_value' });
      continue;
    }

    if (isSelect) {
      const matched = matchTextSelectOption(field.options ?? [], rawVal);
      if (!matched) {
        skipped.push({ fieldId: field.fieldId, reason: 'option_not_found' });
        continue;
      }
      actions.push({
        fieldId: field.fieldId,
        kind,
        target: 'select',
        value: matched.value,
        optionIndex: matched.index,
      });
    } else {
      actions.push({ fieldId: field.fieldId, kind, target: 'input', value: rawVal });
    }
  }

  return { actions, skipped };
}

const IDENTITY_AUTOCOMPLETE_MAP: Record<string, IdentityFieldKind> = {
  'honorific-prefix': 'title',
  'given-name': 'firstName',
  'additional-name': 'middleName',
  'family-name': 'lastName',
  name: 'fullName',
  username: 'username',
  organization: 'company',
  email: 'email',
  tel: 'phone',
  'tel-national': 'phone',
  'street-address': 'address1',
  'address-line1': 'address1',
  'address-line2': 'address2',
  'address-line3': 'address3',
  'address-level2': 'city',
  'address-level1': 'state',
  'postal-code': 'postalCode',
  country: 'country',
  'country-name': 'country',
};

/** Classifies an identity field (including sensitive gov IDs so planners can refuse them by default). */
export function classifyIdentityField(
  field: FormFieldDescriptor,
):
  | { eligible: true; kind: IdentityFieldKind }
  | { eligible: false; reason: FieldIneligibleReason | 'unclassified' } {
  const elig = checkFieldEligibility(field);
  if (!elig.eligible) return elig;

  const tokens = getAutocompleteTokens(field.autocomplete);
  for (const tok of tokens) {
    const mapped = IDENTITY_AUTOCOMPLETE_MAP[tok];
    if (mapped) return { eligible: true, kind: mapped };
  }

  const text = getNormalizedFieldText(field);
  if (/\b(?:ssn|social\s*security)\b/i.test(text)) return { eligible: true, kind: 'ssn' };
  if (/\bpassport(?:\s*(?:num(?:ber)?|no))?\b/i.test(text)) {
    return { eligible: true, kind: 'passportNumber' };
  }
  if (/\b(?:driver(?:'s|s)?\s*license|license\s*(?:num(?:ber)?|no))\b/i.test(text)) {
    return { eligible: true, kind: 'licenseNumber' };
  }
  if ((field.inputType || '').toLowerCase() === 'email' || /\be[-_\s]?mail\b/i.test(text)) {
    return { eligible: true, kind: 'email' };
  }
  if ((field.inputType || '').toLowerCase() === 'tel' || /\b(?:phone|telephone|mobile)\b/i.test(text)) {
    return { eligible: true, kind: 'phone' };
  }
  if (/\b(?:first\s*name|fname|given[-_\s]?name)\b/i.test(text)) {
    return { eligible: true, kind: 'firstName' };
  }
  if (/\b(?:middle\s*name|mname|additional[-_\s]?name)\b/i.test(text)) {
    return { eligible: true, kind: 'middleName' };
  }
  if (/\b(?:last\s*name|lname|surname|family[-_\s]?name)\b/i.test(text)) {
    return { eligible: true, kind: 'lastName' };
  }
  if (/\b(?:full\s*name|your\s*name)\b/i.test(text)) return { eligible: true, kind: 'fullName' };
  if (/\b(?:company|organization|organisation|employer)\b/i.test(text)) {
    return { eligible: true, kind: 'company' };
  }
  if (/\b(?:address\s*(?:line\s*)?3|apt\s*suite\s*3)\b/i.test(text)) {
    return { eligible: true, kind: 'address3' };
  }
  if (/\b(?:address\s*(?:line\s*)?2|apt|suite|unit)\b/i.test(text)) {
    return { eligible: true, kind: 'address2' };
  }
  if (/\b(?:street|address\s*(?:line\s*)?1|address1)\b/i.test(text)) {
    return { eligible: true, kind: 'address1' };
  }
  if (/\b(?:city|town|locality)\b/i.test(text)) return { eligible: true, kind: 'city' };
  if (/\b(?:state|province|region)\b/i.test(text)) return { eligible: true, kind: 'state' };
  if (/\b(?:zip|postal(?:\s*code)?|postcode)\b/i.test(text)) {
    return { eligible: true, kind: 'postalCode' };
  }
  if (/\bcountry\b/i.test(text)) return { eligible: true, kind: 'country' };
  if (/\busername\b/i.test(text)) return { eligible: true, kind: 'username' };
  if (/\b(?:title|salutation|prefix)\b/i.test(text)) return { eligible: true, kind: 'title' };
  return { eligible: false, reason: 'unclassified' };
}

/**
 * Plans click-only identity fills.
 * Refuses `ssn`, `passportNumber`, and `licenseNumber` unless `opts.includeSensitiveGovIds === true`.
 */
export function planIdentityFill(
  fields: readonly FormFieldDescriptor[],
  data: IdentityFillData,
  opts: IdentityFillOptions = {},
): FillPlanResult<IdentityFieldKind> {
  const actions: PlannedFillAction<IdentityFieldKind>[] = [];
  const skipped: Array<{ fieldId: string; reason: FillSkipReason }> = [];
  const includeGovIds = opts.includeSensitiveGovIds === true;

  for (const field of fields) {
    const cls = classifyIdentityField(field);
    if (!cls.eligible) {
      skipped.push({ fieldId: field.fieldId, reason: cls.reason });
      continue;
    }
    const { kind } = cls;
    if (SENSITIVE_GOV_ID_KINDS.has(kind) && !includeGovIds) {
      skipped.push({ fieldId: field.fieldId, reason: 'sensitive_gov_id_opt_in_required' });
      continue;
    }
    let val = (data[kind] ?? '').trim();
    if (!val && kind === 'fullName') {
      val = [data.firstName, data.middleName, data.lastName]
        .map((s) => (s ?? '').trim())
        .filter(Boolean)
        .join(' ');
    }
    if (!val) {
      skipped.push({ fieldId: field.fieldId, reason: 'missing_value' });
      continue;
    }
    if (field.tagName.toLowerCase() === 'select') {
      const matched = matchTextSelectOption(field.options ?? [], val);
      if (!matched) {
        skipped.push({ fieldId: field.fieldId, reason: 'option_not_found' });
        continue;
      }
      actions.push({
        fieldId: field.fieldId,
        kind,
        target: 'select',
        value: matched.value,
        optionIndex: matched.index,
      });
    } else {
      actions.push({ fieldId: field.fieldId, kind, target: 'input', value: val });
    }
  }

  return { actions, skipped };
}

export type IdentifierFieldKind = 'email' | 'username' | 'either';

export interface IdentifierFillChoice {
  kind: 'username' | 'email';
  label: 'Fill username' | 'Fill email';
  value: string;
}

/** Classifies a login identifier field as `'email'`, `'username'`, `'either'`, or `null`. */
export function classifyIdentifierField(field: FormFieldDescriptor): IdentifierFieldKind | null {
  const elig = checkFieldEligibility(field);
  if (!elig.eligible) return null;
  if (field.tagName.toLowerCase() !== 'input') return null;

  const text = getNormalizedFieldText(field);
  if (OTP_RE.test(text)) return null;

  const type = (field.inputType || 'text').toLowerCase();
  const tokens = getAutocompleteTokens(field.autocomplete);
  if (type === 'email' || tokens.includes('email')) return 'email';
  if (tokens.includes('username')) return 'username';

  const looksEmail = /\be[-_\s]?mail\b/i.test(text);
  const looksUser = /\b(?:user[-_\s]?name|login[-_\s]?id|account[-_\s]?id)\b/i.test(text);
  if (looksEmail && looksUser) return 'either';
  if (looksEmail) return 'email';
  if (looksUser) return 'username';
  if (/\b(?:login|sign[-_\s]?in|account|identifier)\b/i.test(text)) return 'either';
  return null;
}

/**
 * F8: Produces explicit click-choice fill options (`Fill username` / `Fill email`)
 * when a login item has distinct username and email values, or a single choice when identical.
 */
export function buildIdentifierFillChoices(params: {
  field: FormFieldDescriptor;
  username?: string | null;
  emailCandidates?: readonly (string | null | undefined)[];
}): {
  targetKind: IdentifierFieldKind | null;
  choices: IdentifierFillChoice[];
  recommended: 'username' | 'email' | null;
} {
  const targetKind = classifyIdentifierField(params.field);
  if (!targetKind) {
    return { targetKind: null, choices: [], recommended: null };
  }
  const username = (params.username ?? '').trim();
  const candidateEmail = (params.emailCandidates ?? [])
    .map((e) => (e ?? '').trim())
    .find((e) => EMAIL_VALUE_RE.test(e)) ?? (EMAIL_VALUE_RE.test(username) ? username : '');

  const userChoice: IdentifierFillChoice | null = username
    ? { kind: 'username', label: 'Fill username', value: username }
    : null;
  const emailChoice: IdentifierFillChoice | null = candidateEmail
    ? { kind: 'email', label: 'Fill email', value: candidateEmail }
    : null;

  if (!userChoice && !emailChoice) {
    return { targetKind, choices: [], recommended: null };
  }
  if (userChoice && emailChoice && userChoice.value.toLowerCase() === emailChoice.value.toLowerCase()) {
    const single = targetKind === 'email' ? emailChoice : userChoice;
    return { targetKind, choices: [single], recommended: single.kind };
  }

  const ordered: IdentifierFillChoice[] =
    targetKind === 'email'
      ? [emailChoice, userChoice].filter((c): c is IdentifierFillChoice => c !== null)
      : [userChoice, emailChoice].filter((c): c is IdentifierFillChoice => c !== null);

  return {
    targetKind,
    choices: ordered,
    recommended: ordered[0]?.kind ?? null,
  };
}
