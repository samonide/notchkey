// Pure field-eligibility classifier for v2 inline autofill (and future auto-save).
// Intentionally independent of src/fill/page.ts so page.ts remains self-contained for executeScript.

import type { InlineFieldKind } from '../types/inline.js';

export interface FieldPolicyOptions {
  /** Honor Bitwarden's data-bwignore attribute (off by default). */
  honorBwIgnore?: boolean;
}

export interface FieldSnapshot {
  tagName: string;
  inputType: string;
  autocomplete: string;
  name: string;
  id: string;
  placeholder: string;
  ariaLabel: string;
  disabled: boolean;
  readOnly: boolean;
  hidden: boolean;
  ariaHidden: boolean;
  inert: boolean;
  inCrossOriginIframe?: boolean;
  inClosedShadowRoot?: boolean;
  hasNkIgnore: boolean;
  hasBwIgnore: boolean;
  formAutocomplete: string;
  formRole: string;
  hasCaptchaWrapper: boolean;
  /** True when the field's form/container has a visible password input. */
  hasPassword: boolean;
  /** True when the form looks like a login form (for autocomplete=off password handling). */
  isLoginForm: boolean;
  /** True when the form looks like a signup/registration form. */
  isSignup: boolean;
  /** True when the form has both current-password and new-password fields. */
  isPasswordChange: boolean;
  /** Optional input maxLength attribute (used to detect split multi-box OTP inputs). */
  maxLength?: number;
  /** Optional input inputmode attribute (e.g. "numeric"). */
  inputMode?: string;
}

export type FieldExcludeReason =
  | 'not_input'
  | 'unsupported_type'
  | 'disabled'
  | 'readonly'
  | 'hidden'
  | 'aria_hidden'
  | 'inert'
  | 'cross_origin_iframe'
  | 'closed_shadow_root'
  | 'nkignore'
  | 'bwignore'
  | 'otp'
  | 'search'
  | 'captcha'
  | 'not_username'
  | 'autocomplete_off'
  | 'signup_form'
  | 'not_password'
  | 'not_suggest_field'
  | 'not_otp_field';

export type FieldClassification =
  | { eligible: true; kind: InlineFieldKind }
  | { eligible: false; reason: FieldExcludeReason };

export type SuggestFieldClassification =
  | { eligible: true }
  | { eligible: false; reason: FieldExcludeReason };

export type OtpFieldClassification =
  | { eligible: true; kind: 'otp-single' | 'otp-split' }
  | { eligible: false; reason: FieldExcludeReason };

const ELIGIBLE_TYPES = new Set(['password', 'text', 'email', 'tel']);
const OTP_ELIGIBLE_TYPES = new Set(['text', 'tel', 'number', 'password']);
const OTP_RE =
  /(?:^|[^a-z0-9])(?:otp|2fa|mfa|totp)(?:$|[^a-z0-9])|one.?time|verif|auth.?code|passcode/i;
const SEARCH_RE = /\bsearch\b|\bquery\b|\bq\b/i;
const CAPTCHA_RE = /captcha|g-recaptcha|h-captcha|cf-turnstile|turnstile/i;
const NOT_A_USERNAME_RE =
  /search|query|\bq\b|newsletter|subscri|coupon|promo|captcha|otp|one.?time|2fa|mfa|verif|passcode|code|token|\bpin\b|zip|postal/i;
const CAPTCHA_IFRAME_RE = /recaptcha|hcaptcha|turnstile/i;
const MAX_ANCESTOR_WALK = 8;

function autocompleteTokens(raw: string): string[] {
  return raw
    .toLowerCase()
    .split(/\s+/)
    .filter((t) => t.length > 0);
}

function fieldWords(s: FieldSnapshot): string {
  return `${s.name} ${s.id} ${s.placeholder} ${s.ariaLabel}`;
}

function commonExcludeReason(
  snap: FieldSnapshot,
  opts: FieldPolicyOptions = {},
): FieldExcludeReason | null {
  if (snap.tagName.toLowerCase() !== 'input') {
    return 'not_input';
  }
  const type = snap.inputType.toLowerCase();
  if (!ELIGIBLE_TYPES.has(type)) {
    return type === 'search' ? 'search' : type === 'hidden' ? 'hidden' : 'unsupported_type';
  }
  if (snap.inCrossOriginIframe) return 'cross_origin_iframe';
  if (snap.inClosedShadowRoot) return 'closed_shadow_root';
  if (snap.disabled) return 'disabled';
  if (snap.readOnly) return 'readonly';
  if (snap.hidden) return 'hidden';
  if (snap.ariaHidden) return 'aria_hidden';
  if (snap.inert) return 'inert';
  if (snap.hasNkIgnore) return 'nkignore';
  if (opts.honorBwIgnore === true && snap.hasBwIgnore) {
    return 'bwignore';
  }

  const tokens = autocompleteTokens(snap.autocomplete);
  const words = fieldWords(snap);

  if (tokens.includes('one-time-code') || OTP_RE.test(words)) {
    return 'otp';
  }
  if (
    tokens.includes('search') ||
    snap.formRole.toLowerCase() === 'search' ||
    (type !== 'password' && SEARCH_RE.test(words))
  ) {
    return 'search';
  }
  if (snap.hasCaptchaWrapper || CAPTCHA_RE.test(words)) {
    return 'captcha';
  }
  return null;
}

/**
 * Pure field classification matrix.
 * - data-nkignore: always suppressed (field or form).
 * - data-bwignore: suppressed only when honorBwIgnore is true (default false).
 * - Hard exclusions: non-input, unsupported type, disabled, readOnly, hidden, aria-hidden,
 *   inert, cross-origin iframe, closed shadow root, OTP/one-time-code, search, CAPTCHA.
 * - autocomplete=off: honored on username-only fields (unless explicit username/email token);
 *   ignored on password fields inside login forms.
 * - Signup forms: no inline fill icon.
 */
export function classifyField(
  snap: FieldSnapshot,
  opts: FieldPolicyOptions = {},
): FieldClassification {
  const excluded = commonExcludeReason(snap, opts);
  if (excluded) return { eligible: false, reason: excluded };

  const type = snap.inputType.toLowerCase();
  const tokens = autocompleteTokens(snap.autocomplete);
  const formTokens = autocompleteTokens(snap.formAutocomplete);
  const words = fieldWords(snap);

  if (snap.isSignup || tokens.includes('new-password')) {
    return { eligible: false, reason: 'signup_form' };
  }

  const isPassword = type === 'password';
  const hasExplicitUserToken = tokens.includes('username') || tokens.includes('email');
  const isAutocompleteOff = tokens.includes('off') || formTokens.includes('off');

  if (isPassword) {
    // Ignore autocomplete=off on password fields in login forms.
    if (isAutocompleteOff && !snap.isLoginForm && !tokens.includes('current-password')) {
      return { eligible: false, reason: 'autocomplete_off' };
    }
    return { eligible: true, kind: 'password' };
  }

  if (NOT_A_USERNAME_RE.test(words)) {
    return { eligible: false, reason: 'not_username' };
  }

  if (isAutocompleteOff && !hasExplicitUserToken && !snap.hasPassword && !snap.isLoginForm) {
    // Honor autocomplete=off on username-only (and non-login fields without explicit username/email token).
    return { eligible: false, reason: 'autocomplete_off' };
  }

  return {
    eligible: true,
    kind: snap.hasPassword ? 'username' : 'username-only',
  };
}

/**
 * Pure OTP / 2FA field eligibility classifier (F5/B6).
 * Non-secret only: never computes or receives TOTP codes or secrets.
 * Accepts single `one-time-code` / OTP inputs and split multi-box (`maxLength === 1`)
 * OTP inputs while enforcing all hard exclusions (disabled, readonly, hidden,
 * cross-origin iframe, closed shadow root, nkignore/bwignore, search, captcha).
 */
export function classifyOtpField(
  snap: FieldSnapshot,
  opts: FieldPolicyOptions = {},
): OtpFieldClassification {
  if (snap.tagName.toLowerCase() !== 'input') {
    return { eligible: false, reason: 'not_input' };
  }
  const type = snap.inputType.toLowerCase();
  if (!OTP_ELIGIBLE_TYPES.has(type)) {
    return {
      eligible: false,
      reason: type === 'search' ? 'search' : type === 'hidden' ? 'hidden' : 'unsupported_type',
    };
  }
  if (snap.inCrossOriginIframe) return { eligible: false, reason: 'cross_origin_iframe' };
  if (snap.inClosedShadowRoot) return { eligible: false, reason: 'closed_shadow_root' };
  if (snap.disabled) return { eligible: false, reason: 'disabled' };
  if (snap.readOnly) return { eligible: false, reason: 'readonly' };
  if (snap.hidden) return { eligible: false, reason: 'hidden' };
  if (snap.ariaHidden) return { eligible: false, reason: 'aria_hidden' };
  if (snap.inert) return { eligible: false, reason: 'inert' };
  if (snap.hasNkIgnore) return { eligible: false, reason: 'nkignore' };
  if (opts.honorBwIgnore === true && snap.hasBwIgnore) {
    return { eligible: false, reason: 'bwignore' };
  }

  const tokens = autocompleteTokens(snap.autocomplete);
  const words = fieldWords(snap);
  if (
    tokens.includes('search') ||
    snap.formRole.toLowerCase() === 'search' ||
    (type !== 'password' && SEARCH_RE.test(words))
  ) {
    return { eligible: false, reason: 'search' };
  }
  if (snap.hasCaptchaWrapper || CAPTCHA_RE.test(words)) {
    return { eligible: false, reason: 'captcha' };
  }
  if (!tokens.includes('one-time-code') && !OTP_RE.test(words)) {
    return { eligible: false, reason: 'not_otp_field' };
  }
  return {
    eligible: true,
    kind: snap.maxLength === 1 ? 'otp-split' : 'otp-single',
  };
}

/**
 * Pure generator-suggestion eligibility classifier (T1 #1).
 * Distinct from saved-login fill: eligible on visible password fields that look like
 * new-password / signup / password-change targets (excluding current-password and all
 * hard exclusions like nkignore, bwignore when enabled, OTP, CAPTCHA, and search).
 */
export function classifySuggestField(
  snap: FieldSnapshot,
  opts: FieldPolicyOptions = {},
): SuggestFieldClassification {
  const excluded = commonExcludeReason(snap, opts);
  if (excluded) return { eligible: false, reason: excluded };

  if (snap.inputType.toLowerCase() !== 'password') {
    return { eligible: false, reason: 'not_password' };
  }
  const tokens = autocompleteTokens(snap.autocomplete);
  if (tokens.includes('current-password')) {
    return { eligible: false, reason: 'not_suggest_field' };
  }
  if (tokens.includes('new-password') || snap.isSignup || snap.isPasswordChange) {
    return { eligible: true };
  }
  return { eligible: false, reason: 'not_suggest_field' };
}

/** Reads valid password length bounds from an input element without mutating it. */
export function extractFieldPasswordBounds(el: HTMLInputElement): { minLength?: number; maxLength?: number } {
  const out: { minLength?: number; maxLength?: number } = {};
  if (typeof el.minLength === 'number' && Number.isInteger(el.minLength) && el.minLength > 0) {
    out.minLength = el.minLength;
  }
  if (typeof el.maxLength === 'number' && Number.isInteger(el.maxLength) && el.maxLength > 0) {
    out.maxLength = el.maxLength;
  }
  return out;
}

function getAttr(el: Element, name: string): string {
  return Element.prototype.getAttribute.call(el, name) ?? '';
}

function hasAttr(el: Element, name: string): boolean {
  return Element.prototype.hasAttribute.call(el, name);
}

function getFormElements(form: HTMLFormElement): ArrayLike<Element> {
  const getter =
    typeof HTMLFormElement !== 'undefined'
      ? Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, 'elements')?.get
      : undefined;
  if (getter) return getter.call(form) as ArrayLike<Element>;
  return Element.prototype.querySelectorAll.call(form, 'input');
}

function isElementVisible(el: HTMLElement): boolean {
  if (el.hidden) return false;
  const style = getComputedStyle(el);
  if (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') {
    return false;
  }
  const rect = el.getBoundingClientRect();
  return rect.width > 0 && rect.height > 0;
}

function checkCaptchaNode(node: Element): boolean {
  if (hasAttr(node, 'data-sitekey')) return true;
  const cls = getAttr(node, 'class');
  const id = getAttr(node, 'id');
  if (CAPTCHA_RE.test(cls) || CAPTCHA_RE.test(id)) return true;
  if (node.tagName.toLowerCase() === 'iframe') {
    const src = getAttr(node, 'src');
    if (CAPTCHA_IFRAME_RE.test(src)) return true;
  }
  return false;
}

function collectScopedInputs(input: HTMLInputElement): HTMLInputElement[] {
  const MAX_INPUTS = 32;
  const form = input.form;
  if (form) {
    const out: HTMLInputElement[] = [];
    const elements = getFormElements(form);
    for (let i = 0; i < elements.length && out.length < MAX_INPUTS; i++) {
      const node = elements[i];
      if (node && node.tagName.toLowerCase() === 'input') {
        out.push(node as HTMLInputElement);
      }
    }
    return out;
  }
  // No <form>: walk up at most 3 ancestors, stopping once the container holds a different visible
  // password input (avoiding stopping on a lone password input inside its own wrapper div).
  let container: Element | null = input.parentElement;
  for (let i = 0; i < 3 && container; i++) {
    if (getAttr(container, 'role').toLowerCase() === 'form') break;
    const pwNodes = container.querySelectorAll('input[type="password"]');
    let hasOtherVisiblePw = false;
    for (let j = 0; j < pwNodes.length; j++) {
      const pw = pwNodes[j];
      if (pw && pw !== input && isElementVisible(pw as HTMLElement)) {
        hasOtherVisiblePw = true;
        break;
      }
    }
    const inputCount = container.querySelectorAll('input').length;
    if (hasOtherVisiblePw || (input.type.toLowerCase() === 'password' && inputCount >= 2)) break;
    container = container.parentElement;
  }
  if (!container) container = input.parentElement;
  if (!container) return [input];
  const tag = container.tagName.toUpperCase();
  if (tag === 'BODY' || tag === 'HTML') return [input];
  const nodes = container.querySelectorAll('input');
  const out: HTMLInputElement[] = [];
  for (let i = 0; i < nodes.length && out.length < MAX_INPUTS; i++) {
    const n = nodes[i];
    if (n) out.push(n as HTMLInputElement);
  }
  return out;
}

/**
 * Form-scoped DOM snapshot for a single focused input.
 * Never scans the whole document.
 */
export function snapshotInputElement(target: EventTarget | null): FieldSnapshot | null {
  if (!target || typeof target !== 'object') return null;
  if (!(target instanceof HTMLInputElement)) return null;

  const form = target.form;
  let ariaHidden = false;
  let inert = false;
  let hasNkIgnore = hasAttr(target, 'data-nkignore') || (form ? hasAttr(form, 'data-nkignore') : false);
  let hasBwIgnore = hasAttr(target, 'data-bwignore') || (form ? hasAttr(form, 'data-bwignore') : false);
  let hasCaptchaWrapper = checkCaptchaNode(target);

  let cur: Element | null = target.parentElement;
  let steps = 0;
  while (cur && steps < MAX_ANCESTOR_WALK) {
    if (getAttr(cur, 'aria-hidden').toLowerCase() === 'true') ariaHidden = true;
    if (hasAttr(cur, 'inert')) inert = true;
    if (hasAttr(cur, 'data-nkignore')) hasNkIgnore = true;
    if (hasAttr(cur, 'data-bwignore')) hasBwIgnore = true;
    if (!hasCaptchaWrapper && checkCaptchaNode(cur)) hasCaptchaWrapper = true;
    cur = cur.parentElement;
    steps++;
  }

  const scoped = collectScopedInputs(target);
  let hasVisiblePass = false;
  let hasCurrentPass = false;
  let hasNewPass = false;
  let hiddenPassCount = 0;

  for (const el of scoped) {
    const t = el.type.toLowerCase();
    const ac = autocompleteTokens(getAttr(el, 'autocomplete'));
    if (ac.includes('current-password')) hasCurrentPass = true;
    if (ac.includes('new-password')) hasNewPass = true;
    if (t === 'password') {
      if (isElementVisible(el)) hasVisiblePass = true;
      else hiddenPassCount++;
    }
  }

  const isPasswordChange = hasCurrentPass && hasNewPass;
  const isSignup = !isPasswordChange && (hasNewPass || (!hasVisiblePass && hiddenPassCount > 1));
  const isLoginForm = !isSignup && (hasVisiblePass || hasCurrentPass);

  return {
    tagName: target.tagName,
    inputType: target.type,
    autocomplete: getAttr(target, 'autocomplete'),
    name: getAttr(target, 'name'),
    id: getAttr(target, 'id'),
    placeholder: getAttr(target, 'placeholder'),
    ariaLabel: getAttr(target, 'aria-label'),
    disabled: target.disabled || target.matches(':disabled'),
    readOnly: target.readOnly,
    hidden: !isElementVisible(target),
    ariaHidden: ariaHidden || getAttr(target, 'aria-hidden').toLowerCase() === 'true',
    inert: inert || hasAttr(target, 'inert'),
    hasNkIgnore,
    hasBwIgnore,
    formAutocomplete: form ? getAttr(form, 'autocomplete') : '',
    formRole: form ? getAttr(form, 'role') : '',
    hasCaptchaWrapper,
    hasPassword: hasVisiblePass,
    isLoginForm,
    isSignup,
    isPasswordChange,
  };
}
