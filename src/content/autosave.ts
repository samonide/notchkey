// Isolated-world content script for v2 auto-save detection (dark in PR 3).
// Invariants:
// - Top frame only.
// - Zero prompt UI, zero Shadow DOM, zero page CSS/DOM mutation, zero network requests.
// - Capture-phase trusted-only submission detectors with 500ms dedupe.
// - Form-scoped classification reusing src/content/field-policy.ts.
// - Bounded SPA/OTP confirmation observer active ONLY while an attempt is pending
//   (max 20s SPA, 45s OTP defer); disconnects immediately on decision/timeout.
// - Never captures or sends OTP codes.

import {
  AUTOSAVE_MAX_PASSWORD_LEN,
  AUTOSAVE_MAX_USERNAME_LEN,
  AUTOSAVE_PORT,
  CONFIRM_SPA_MS,
  OTP_DEFER_MS,
  SUBMIT_DEDUPE_MS,
  type AutoSaveActionHint,
  type AutoSaveChoice,
  type AutoSavePromptKind,
  type AutoSaveSaveOutcome,
  type AutoSaveToBgMessage,
  type BgToAutoSaveMessage,
} from '../types/autosave.js';
import { classifyField, snapshotInputElement, type FieldSnapshot } from './field-policy.js';
import { parentElementCrossingOpenShadow, queryAllOpenShadow } from './shadow-dom.js';
import {
  createDwellGuard,
  INLINE_DWELL_MS,
  INLINE_MIN_OPACITY,
  isRectInsideViewport,
  isStyleVisible,
  isTopmostAtPoint,
  makeHostTagName,
  shouldAcceptPointerEvent,
} from './ui.js';

export interface AutoSaveFieldInput {
  snapshot: FieldSnapshot;
  value: string;
}

export type AutoSaveClassification =
  | {
      ok: true;
      actionHint: AutoSaveActionHint;
      username: string;
      password: string;
      newPassword?: string;
    }
  | {
      ok: false;
      reason:
        | 'search'
        | 'captcha'
        | 'otp'
        | 'no_password'
        | 'no_new_password'
        | 'confirm_mismatch'
        | 'oversized'
        | 'ignored';
    };

const OTP_URL_RE = /\/(?:2fa|mfa|verify|challenge)(?:\/|$|\?|#)/i;
const DIGIT_CODE_RE = /\b(?:otp|code|totp|2fa|mfa|verif|pin)\b/i;
const SUBMIT_TEXT_RE =
  /\b(?:log\s*in|sign\s*in|sign\s*up|register|create\s+account|continue|next|save|update|change\s+password|reset\s+password|submit)\b/i;
const ERROR_TEXT_RE =
  /\b(?:error|incorrect|invalid|wrong|failed|unauthori[sz]ed|try\s+again|doesn['’]t\s+match|do\s+not\s+match)\b/i;
const NEWSLETTER_COUPON_RE = /newsletter|subscri|coupon|promo|discount/i;

const MAX_FORM_INPUTS = 32;
const OBSERVE_POLL_MS = 250;
const OBSERVE_DEBOUNCE_MS = 250;

function autocompleteTokens(raw: string): string[] {
  return raw
    .toLowerCase()
    .split(/\s+/)
    .filter((t) => t.length > 0);
}

function fieldWords(s: FieldSnapshot): string {
  return `${s.name} ${s.id} ${s.placeholder} ${s.ariaLabel}`;
}

export function isSubmitLikeText(text: string): boolean {
  return SUBMIT_TEXT_RE.test(text);
}

export function extractErrorIndicator(text: string): boolean {
  return ERROR_TEXT_RE.test(text);
}

export function hasOtpChallengeInSnapshot(opts: {
  url?: string;
  hasOtpInput?: boolean;
  hasDigitCodeInput?: boolean;
}): boolean {
  if (opts.hasOtpInput || opts.hasDigitCodeInput) return true;
  if (opts.url) {
    try {
      const u = new URL(opts.url);
      if (OTP_URL_RE.test(u.pathname)) return true;
    } catch {
      if (OTP_URL_RE.test(opts.url)) return true;
    }
  }
  return false;
}

/**
 * Pure form-scoped submission classifier reusing src/content/field-policy.ts.
 * Never returns OTP codes; excludes search, GET-without-password, CAPTCHA, newsletter/coupon.
 */
export function classifySubmissionForm(
  fields: readonly AutoSaveFieldInput[],
  opts: {
    formMethod?: string;
    hasCaptcha?: boolean;
    formRole?: string;
    honorBwIgnore?: boolean;
  } = {},
): AutoSaveClassification {
  const role = (opts.formRole ?? '').toLowerCase();
  if (role === 'search') return { ok: false, reason: 'search' };
  if (opts.hasCaptcha) return { ok: false, reason: 'captcha' };

  const visiblePasswords: AutoSaveFieldInput[] = [];
  const currentPasswords: AutoSaveFieldInput[] = [];
  const newPasswords: AutoSaveFieldInput[] = [];
  let hasSearchInput = false;
  let hasOtpInput = false;

  for (const f of fields) {
    const s = f.snapshot;
    if (s.disabled || s.hidden || s.ariaHidden || s.inert) continue;
    const type = s.inputType.toLowerCase();
    const tokens = autocompleteTokens(s.autocomplete);
    const words = fieldWords(s);

    if (s.hasNkIgnore || (opts.honorBwIgnore === true && s.hasBwIgnore)) {
      continue;
    }
    if (s.hasCaptchaWrapper) {
      return { ok: false, reason: 'captcha' };
    }
    if (type === 'search' || tokens.includes('search')) {
      hasSearchInput = true;
      continue;
    }
    if (tokens.includes('one-time-code')) {
      hasOtpInput = true;
      continue;
    }
    if (type === 'password') {
      visiblePasswords.push(f);
      if (tokens.includes('current-password')) currentPasswords.push(f);
      if (tokens.includes('new-password')) newPasswords.push(f);
    }
  }

  const method = (opts.formMethod ?? '').toLowerCase();
  if (visiblePasswords.length === 0) {
    if (hasSearchInput || method === 'get') return { ok: false, reason: 'search' };
    if (hasOtpInput) return { ok: false, reason: 'otp' };
    return { ok: false, reason: 'no_password' };
  }

  // Determine username candidate (best eligible non-password field before first password).
  const firstPwIdx = fields.indexOf(visiblePasswords[0]!);
  let username = '';
  for (let i = 0; i < firstPwIdx; i++) {
    const f = fields[i]!;
    const s = f.snapshot;
    const type = s.inputType.toLowerCase();
    if (type === 'password') continue;
    const words = fieldWords(s);
    if (NEWSLETTER_COUPON_RE.test(words)) continue;
    const res = classifyField(
      {
        ...s,
        // For submission reading, do not suppress username because of autocomplete=off or signup.
        isSignup: false,
        formAutocomplete: '',
        autocomplete: autocompleteTokens(s.autocomplete)
          .filter((t) => t !== 'off')
          .join(' '),
      },
      { honorBwIgnore: opts.honorBwIgnore },
    );
    if (res.eligible && f.value.trim().length > 0) {
      username = f.value;
    }
  }

  // Classify action hint: password-change | signup | login.
  let actionHint: AutoSaveActionHint = 'login';
  let password = '';
  let newPassword: string | undefined;

  if (currentPasswords.length > 0 && newPasswords.length > 0) {
    actionHint = 'password-change';
    password = currentPasswords[0]!.value;
    const primary = newPasswords[0]!.value;
    if (!primary) return { ok: false, reason: 'no_new_password' };
    if (newPasswords.length >= 2 && newPasswords[1]!.value !== primary) {
      return { ok: false, reason: 'confirm_mismatch' };
    }
    newPassword = primary;
  } else if (newPasswords.length > 0) {
    actionHint = 'signup';
    const primary = newPasswords[0]!.value;
    if (!primary) return { ok: false, reason: 'no_new_password' };
    if (newPasswords.length >= 2 && newPasswords[1]!.value !== primary) {
      return { ok: false, reason: 'confirm_mismatch' };
    }
    password = primary;
    newPassword = primary;
  } else if (visiblePasswords.length >= 3) {
    actionHint = 'password-change';
    password = visiblePasswords[0]!.value;
    const primary = visiblePasswords[1]!.value;
    const confirm = visiblePasswords[2]!.value;
    if (!primary) return { ok: false, reason: 'no_new_password' };
    if (confirm !== primary) return { ok: false, reason: 'confirm_mismatch' };
    newPassword = primary;
  } else if (visiblePasswords.length === 2) {
    actionHint = 'signup';
    const primary = visiblePasswords[0]!.value;
    const confirm = visiblePasswords[1]!.value;
    if (!primary) return { ok: false, reason: 'no_new_password' };
    if (confirm !== primary) return { ok: false, reason: 'confirm_mismatch' };
    password = primary;
    newPassword = primary;
  } else {
    actionHint = 'login';
    password = visiblePasswords[0]!.value;
    if (!password) return { ok: false, reason: 'no_password' };
  }

  if (
    username.length > AUTOSAVE_MAX_USERNAME_LEN ||
    password.length > AUTOSAVE_MAX_PASSWORD_LEN ||
    (newPassword !== undefined && newPassword.length > AUTOSAVE_MAX_PASSWORD_LEN)
  ) {
    return { ok: false, reason: 'oversized' };
  }

  if (actionHint === 'password-change' && !newPassword) {
    return { ok: false, reason: 'no_new_password' };
  }

  return {
    ok: true,
    actionHint,
    username,
    password,
    ...(newPassword !== undefined ? { newPassword } : {}),
  };
}

export interface SubmitDeduper {
  shouldProcess(formKey: string, nowMs?: number): boolean;
  clear(): void;
}

export function createSubmitDeduper(
  windowMs = SUBMIT_DEDUPE_MS,
  now: () => number = () => Date.now(),
): SubmitDeduper {
  const lastSeen = new Map<string, number>();
  return {
    shouldProcess(formKey: string, nowMs = now()): boolean {
      const prev = lastSeen.get(formKey);
      if (prev !== undefined && nowMs - prev < windowMs) {
        return false;
      }
      lastSeen.set(formKey, nowMs);
      return true;
    },
    clear() {
      lastSeen.clear();
    },
  };
}

interface MinimalPort {
  postMessage(message: unknown): void;
  disconnect(): void;
  onMessage: { addListener(cb: (msg: unknown) => void): void };
  onDisconnect: { addListener(cb: () => void): void };
}

interface MinimalRuntime {
  id?: string;
  connect?(info: { name: string }): MinimalPort;
}

function getRuntime(): MinimalRuntime | null {
  const g = globalThis as unknown as {
    browser?: { runtime?: MinimalRuntime };
    chrome?: { runtime?: MinimalRuntime };
  };
  return g.browser?.runtime ?? g.chrome?.runtime ?? null;
}

function randomId(): string {
  try {
    if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
      return crypto.randomUUID();
    }
    const bytes = new Uint8Array(16);
    crypto.getRandomValues(bytes);
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  } catch {
    return `${Date.now().toString(36)}-${Math.random().toString(36).slice(2)}`;
  }
}

function getAttr(el: Element, name: string): string {
  return Element.prototype.getAttribute.call(el, name) ?? '';
}

export function collectScopedInputs(
  root: Element,
  skipElements?: ReadonlySet<Element>,
): HTMLInputElement[] {
  const out: HTMLInputElement[] = [];
  const seen = new Set<Element>();
  const pushInput = (n: Element | null | undefined): void => {
    if (!n || out.length >= MAX_FORM_INPUTS || seen.has(n)) return;
    if (skipElements?.has(n)) return;
    if ((n.tagName || '').toLowerCase() === 'input') {
      seen.add(n);
      out.push(n as HTMLInputElement);
    }
  };
  const isForm = typeof HTMLFormElement !== 'undefined' && root instanceof HTMLFormElement;
  if (isForm) {
    const getter = Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, 'elements')?.get;
    const els: ArrayLike<Element> = getter ? (getter.call(root) as ArrayLike<Element>) : [];
    for (let i = 0; i < els.length && out.length < MAX_FORM_INPUTS; i++) {
      pushInput(els[i]);
    }
  }
  if (out.length < MAX_FORM_INPUTS) {
    const nodes = queryAllOpenShadow<HTMLInputElement>(root, 'input', {
      maxResults: isForm ? MAX_FORM_INPUTS : MAX_FORM_INPUTS - out.length,
      skipElements,
    });
    for (let i = 0; i < nodes.length && out.length < MAX_FORM_INPUTS; i++) {
      pushInput(nodes[i]);
    }
  }
  return out;
}

function resolveEventTargetElement(
  ev: Event,
  skipElements?: ReadonlySet<Element>,
): Element | null {
  const path = typeof ev.composedPath === 'function' ? ev.composedPath() : [];
  if (skipElements?.size) {
    for (const node of path) {
      if (node instanceof Element && skipElements.has(node)) return null;
    }
  }
  let target: Element | null = null;
  for (const node of path) {
    if (node instanceof Element) {
      target = node;
      break;
    }
  }
  if (!target && ev.target instanceof Element) {
    target = ev.target;
  }
  if (!target) return null;
  if (skipElements?.size) {
    let cur: Element | null = target;
    for (let i = 0; i < 32 && cur; i++) {
      if (skipElements.has(cur)) return null;
      cur = parentElementCrossingOpenShadow(cur);
    }
  }
  return target;
}

function findContainer(
  el: Element | null,
  skipElements?: ReadonlySet<Element>,
): Element | null {
  if (!el) return null;
  if (el instanceof HTMLFormElement) return el;
  if (el instanceof HTMLInputElement && el.form) return el.form;
  const closestForm = Element.prototype.closest.call(el, 'form,[role="form"]');
  if (closestForm) return closestForm;
  let cur: Element | null = parentElementCrossingOpenShadow(el);
  let fallback: Element | null = null;
  let fallbackChecked = 0;
  for (let i = 0; i < 32 && cur; i++) {
    if (cur.tagName === 'BODY' || cur.tagName === 'HTML') break;
    if (skipElements?.has(cur)) return null;
    if (
      cur instanceof HTMLFormElement ||
      cur.tagName === 'FORM' ||
      getAttr(cur, 'role').toLowerCase() === 'form'
    ) {
      return cur;
    }
    if (
      !fallback &&
      fallbackChecked < 6 &&
      queryAllOpenShadow(cur, 'input[type="password"]', { maxResults: 1, skipElements }).length > 0
    ) {
      fallback = cur;
    }
    fallbackChecked += 1;
    cur = parentElementCrossingOpenShadow(cur);
  }
  return fallback;
}

function isInputVisible(el: HTMLInputElement): boolean {
  if (el.hidden || el.disabled) return false;
  const cs = window.getComputedStyle(el);
  if (cs.display === 'none' || cs.visibility === 'hidden' || cs.opacity === '0') return false;
  const r = el.getBoundingClientRect();
  return r.width > 0 && r.height > 0;
}

export function detectPageSignals(
  doc: Document = document,
  skipElements?: ReadonlySet<Element>,
): { hasVisiblePassword: boolean; hasOtpChallenge: boolean } {
  const pwNodes = queryAllOpenShadow<HTMLInputElement>(doc, 'input[type="password"]', {
    maxResults: MAX_FORM_INPUTS,
    skipElements,
  });
  let hasVisiblePassword = false;
  for (const pw of pwNodes) {
    if (isInputVisible(pw)) {
      hasVisiblePassword = true;
      break;
    }
  }
  let hasOtpInput = false;
  let hasDigitCodeInput = false;
  const otpNodes = queryAllOpenShadow<HTMLInputElement>(
    doc,
    'input[autocomplete~="one-time-code"]',
    { maxResults: 8, skipElements },
  );
  for (const otp of otpNodes) {
    if (isInputVisible(otp)) {
      hasOtpInput = true;
      break;
    }
  }
  if (!hasOtpInput) {
    const codeNodes = queryAllOpenShadow<HTMLInputElement>(
      doc,
      'input[inputmode="numeric"], input[maxlength="6"], input[maxlength="8"]',
      { maxResults: 8, skipElements },
    );
    for (const inp of codeNodes) {
      if (!isInputVisible(inp)) continue;
      const meta = `${getAttr(inp, 'name')} ${getAttr(inp, 'id')} ${getAttr(inp, 'placeholder')} ${getAttr(inp, 'aria-label')}`;
      if (DIGIT_CODE_RE.test(meta)) {
        hasDigitCodeInput = true;
        break;
      }
    }
  }
  return {
    hasVisiblePassword,
    hasOtpChallenge: hasOtpChallengeInSnapshot({
      url: typeof window !== 'undefined' && window.location ? window.location.href : '',
      hasOtpInput,
      hasDigitCodeInput,
    }),
  };
}

export function detectErrorIndicator(
  doc: Document = document,
  skipElements?: ReadonlySet<Element>,
): boolean {
  const nodes = queryAllOpenShadow<HTMLElement>(doc, '[role="alert"], [aria-live="assertive"]', {
    maxResults: 8,
    skipElements,
  });
  for (const el of nodes) {
    const text = (el.textContent ?? '').slice(0, 256);
    if (text && extractErrorIndicator(text)) return true;
  }
  return false;
}

const GUARD_KEY = Symbol.for('notchkey.autosave.dark');
const PROMPT_CRITICAL_STYLES: ReadonlyArray<readonly [string, string]> = [
  ['all', 'initial'],
  ['position', 'fixed'],
  ['top', '12px'],
  ['right', '12px'],
  ['z-index', '2147483647'],
  ['display', 'block'],
  ['visibility', 'visible'],
  ['opacity', '1'],
  ['pointer-events', 'auto'],
  ['contain', 'layout style'],
  ['color-scheme', 'light dark'],
  ['margin', '0'],
  ['padding', '0'],
  ['border', '0'],
  ['background', 'transparent'],
  ['transform', 'none'],
];
const CRITICAL_HOST_ATTRS = new Set(['style', 'class', 'hidden', 'inert', 'aria-hidden']);

export function savedOutcomeMessage(outcome: AutoSaveSaveOutcome): string {
  switch (outcome) {
    case 'saved':
      return 'Saved';
    case 'updated':
      return 'Updated';
    case 'conflict':
      return 'Open notchkey to review';
    case 'reprompt_required':
      return 'Master password required — update this login in notchkey.';
    case 'pending':
    case 'failed':
      return 'Couldn’t save yet. Open notchkey.';
  }
}

export function promptTitleFor(kind: AutoSavePromptKind, host: string): string {
  return kind === 'update'
    ? `Update saved login for ${host}?`
    : `Save password for ${host}?`;
}

export function promptHeaderFor(kind: AutoSavePromptKind): string {
  return kind === 'update' ? 'Update saved password?' : 'Save login to notchkey?';
}

export function promptStatusFor(kind: AutoSavePromptKind): string {
  return kind === 'update' ? 'Password update captured' : 'Login captured';
}

export function buildPromptStyles(): string {
  return `
:host, *:not(style), *::before, *::after {
  all: initial;
  box-sizing: border-box;
  font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  -webkit-font-smoothing: antialiased;
}
style {
  display: none !important;
}
:host {
  --nk-bg: #fbfaf7;
  --nk-ink: #1e1d19;
  --nk-ink-2: #5b574e;
  --nk-sunk: #f2efe8;
  --nk-sunk-hover: #e7e3d9;
  --nk-edge: rgba(30, 29, 25, 0.22);
  --nk-good: #1f6b45;
  --nk-plate: #f2efe8;
  --nk-shadow: 0 12px 30px rgba(0, 0, 0, 0.18);
}
.nk-stack {
  display: flex;
  flex-direction: column;
  gap: 10px;
  width: 324px;
  max-width: calc(100vw - 16px);
  pointer-events: none;
}
.nk-card {
  display: flex;
  flex-direction: column;
  width: 100%;
  border-radius: 12px;
  border: 1px solid var(--nk-edge);
  background: var(--nk-bg);
  color: var(--nk-ink);
  box-shadow: var(--nk-shadow);
  overflow: hidden;
  pointer-events: auto;
}
.nk-plate {
  display: flex;
  align-items: center;
  gap: 9px;
  padding: 10px 10px 10px 12px;
  background: var(--nk-plate);
  border-bottom: 1px solid var(--nk-edge);
}
.nk-tile {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex: 0 0 28px;
  width: 28px;
  height: 28px;
  border-radius: 8px;
  background: var(--nk-ink);
  color: var(--nk-bg);
  font-size: 13px;
  font-weight: 700;
  text-transform: uppercase;
}
.nk-hd-tx {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 1px;
}
.nk-title {
  font-size: 14px;
  font-weight: 700;
  line-height: 18px;
  color: var(--nk-ink);
  overflow-wrap: anywhere;
}
.nk-host {
  font-size: 12px;
  line-height: 16px;
  color: var(--nk-ink-2);
  overflow-wrap: anywhere;
}
.nk-x {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex: 0 0 26px;
  width: 26px;
  height: 26px;
  border-radius: 6px;
  border: 0;
  background: transparent;
  color: var(--nk-ink-2);
  font-size: 16px;
  font-weight: 600;
  line-height: 1;
  cursor: pointer;
}
.nk-x:hover {
  background: var(--nk-sunk-hover);
  color: var(--nk-ink);
}
.nk-body {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 10px 12px 11px;
}
.nk-meta {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  line-height: 16px;
  color: var(--nk-ink-2);
  white-space: normal;
  overflow-wrap: anywhere;
}
.nk-folder {
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 6px 9px;
  border-radius: 6px;
  background: var(--nk-sunk);
  font-size: 12px;
  line-height: 16px;
  color: var(--nk-ink-2);
  overflow-wrap: anywhere;
}
.nk-folder b {
  color: var(--nk-ink);
  font-weight: 600;
}
.nk-btns {
  display: flex;
  gap: 6px;
}
.nk-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  height: 32px;
  padding: 0 12px;
  border-radius: 7px;
  border: 1px solid var(--nk-edge);
  background: var(--nk-sunk);
  color: var(--nk-ink);
  font-size: 12px;
  font-weight: 600;
  line-height: 16px;
  cursor: pointer;
}
.nk-btn:hover {
  background: var(--nk-sunk-hover);
}
.nk-btn.primary {
  flex: 1;
  background: var(--nk-ink);
  color: var(--nk-bg);
  border-color: var(--nk-ink);
}
.nk-btn.primary:hover {
  opacity: 0.92;
}
.nk-sub {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.nk-link {
  border: 0;
  background: transparent;
  color: var(--nk-ink-2);
  font-size: 12px;
  font-weight: 600;
  line-height: 16px;
  padding: 2px 4px;
  border-radius: 4px;
  cursor: pointer;
}
.nk-link:hover {
  background: var(--nk-sunk);
  color: var(--nk-ink);
}
.nk-btn:focus-visible, .nk-link:focus-visible, .nk-x:focus-visible {
  outline: 2px solid var(--nk-ink);
  outline-offset: 2px;
}
.nk-card[data-dwell="1"] .nk-btn,
.nk-card[data-dwell="1"] .nk-link,
.nk-card[data-dwell="1"] .nk-x {
  pointer-events: none;
  opacity: 0.7;
  cursor: default;
}
.nk-toast {
  display: flex;
  align-items: center;
  gap: 8px;
  width: 100%;
  max-width: calc(100vw - 16px);
  padding: 10px 12px;
  border-radius: 10px;
  border: 1px solid var(--nk-edge);
  background: var(--nk-bg);
  color: var(--nk-ink);
  font-size: 12px;
  font-weight: 600;
  line-height: 16px;
  white-space: normal;
  overflow-wrap: anywhere;
  box-shadow: var(--nk-shadow);
  pointer-events: none;
}
.nk-toast > span:not(.nk-saved-dot) {
  color: var(--nk-ink);
  font-size: 12px;
  font-weight: 600;
  line-height: 16px;
}
.nk-saved-dot {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex: 0 0 18px;
  width: 18px;
  height: 18px;
  border-radius: 999px;
  background: var(--nk-good);
  color: var(--nk-bg);
  font-size: 11px;
  font-weight: 700;
  line-height: 1;
}
@media (prefers-color-scheme: dark) {
  :host {
    --nk-bg: #1f1e1b;
    --nk-ink: #f4f2ec;
    --nk-ink-2: #c5bfb2;
    --nk-sunk: #2b2925;
    --nk-sunk-hover: #38352f;
    --nk-edge: rgba(244, 242, 236, 0.22);
    --nk-good: #52c086;
    --nk-plate: #272521;
    --nk-shadow: 0 12px 30px rgba(0, 0, 0, 0.45);
  }
}
`.trim();
}

const MAX_STACK_ITEMS = 4;

interface ToastEntry {
  key: string;
  attemptId: string | null;
  kind: 'prompt' | 'saved';
  el: HTMLDivElement;
  dwell: ReturnType<typeof createDwellGuard> | null;
  dwellTimer: number | null;
  toastTimer: number | null;
}

export function createPromptUi(onChoice: (attemptId: string, choice: AutoSaveChoice) => void) {
  let host: HTMLElement | null = null;
  let stackEl: HTMLDivElement | null = null;
  let hostObserver: MutationObserver | null = null;
  let applyingOwnStyle = false;
  let keyListenerAttached = false;
  const entries: ToastEntry[] = [];

  const clearEntryTimers = (entry: ToastEntry): void => {
    if (entry.dwellTimer !== null) {
      window.clearTimeout(entry.dwellTimer);
      entry.dwellTimer = null;
    }
    if (entry.toastTimer !== null) {
      window.clearTimeout(entry.toastTimer);
      entry.toastTimer = null;
    }
  };

  const destroyHost = (): void => {
    hostObserver?.disconnect();
    hostObserver = null;
    if (keyListenerAttached) {
      document.removeEventListener('keydown', onKeyDown, { capture: true });
      keyListenerAttached = false;
    }
    host?.remove();
    host = null;
    stackEl = null;
  };

  const removeEntry = (key: string): void => {
    const idx = entries.findIndex((e) => e.key === key);
    if (idx === -1) return;
    const [entry] = entries.splice(idx, 1);
    clearEntryTimers(entry!);
    entry!.el.remove();
    if (entries.length === 0) destroyHost();
  };

  const destroy = (): void => {
    while (entries.length > 0) {
      const entry = entries.pop()!;
      clearEntryTimers(entry);
      entry.el.remove();
    }
    destroyHost();
  };

  const onKeyDown = (ev: KeyboardEvent): void => {
    if (!ev.isTrusted || ev.key !== 'Escape') return;
    let top: ToastEntry | undefined;
    for (let i = entries.length - 1; i >= 0; i--) {
      if (entries[i]!.kind === 'prompt' && entries[i]!.attemptId) {
        top = entries[i];
        break;
      }
    }
    if (!top || !top.attemptId) return;
    ev.preventDefault();
    const id = top.attemptId;
    removeEntry(top.key);
    onChoice(id, 'dismiss');
  };

  const checkAncestors = (el: HTMLElement): boolean => {
    const checkVis = (el as HTMLElement & {
      checkVisibility?: (opts?: Record<string, boolean>) => boolean;
    }).checkVisibility;
    if (typeof checkVis === 'function') {
      if (!checkVis.call(el, { opacityProperty: true, visibilityProperty: true, contentVisibilityAuto: true })) {
        return false;
      }
    }
    let cur: Element | null = el;
    while (cur) {
      if (!isStyleVisible(window.getComputedStyle(cur), INLINE_MIN_OPACITY)) return false;
      cur = cur.parentElement;
    }
    return true;
  };

  const ensureHost = (): boolean => {
    if (host && host.isConnected && stackEl) return true;
    destroyHost();
    const root = document.documentElement;
    if (!root) return false;
    const el = document.createElement(makeHostTagName());
    applyingOwnStyle = true;
    try {
      for (const [prop, val] of PROMPT_CRITICAL_STYLES) {
        el.style.setProperty(prop, val, 'important');
      }
    } finally {
      applyingOwnStyle = false;
    }
    let sr: ShadowRoot;
    try {
      sr = el.attachShadow({ mode: 'closed' });
    } catch {
      return false;
    }
    const style = document.createElement('style');
    style.textContent = buildPromptStyles();
    sr.appendChild(style);
    const stack = document.createElement('div');
    stack.className = 'nk-stack';
    stack.setAttribute('role', 'region');
    stack.setAttribute('aria-label', 'notchkey notifications');
    stack.setAttribute('aria-live', 'polite');
    sr.appendChild(stack);
    root.appendChild(el);
    hostObserver = new MutationObserver((records) => {
      if (applyingOwnStyle || !host) return;
      for (const r of records) {
        if (r.type === 'attributes' && r.attributeName && CRITICAL_HOST_ATTRS.has(r.attributeName)) {
          destroy();
          return;
        }
      }
    });
    hostObserver.observe(el, { attributes: true });
    hostObserver.takeRecords();
    host = el;
    stackEl = stack;
    if (!keyListenerAttached) {
      document.addEventListener('keydown', onKeyDown, { capture: true });
      keyListenerAttached = true;
    }
    return true;
  };

  const verifySafe = (ev: MouseEvent, dwell: ReturnType<typeof createDwellGuard>): boolean => {
    if (!host || !host.isConnected) {
      destroy();
      return false;
    }
    if (!shouldAcceptPointerEvent(ev, dwell, true).ok) return false;
    if (!checkAncestors(host)) {
      destroy();
      return false;
    }
    const vp = window.visualViewport
      ? { width: window.visualViewport.width, height: window.visualViewport.height, offsetLeft: window.visualViewport.offsetLeft, offsetTop: window.visualViewport.offsetTop }
      : { width: window.innerWidth, height: window.innerHeight, offsetLeft: 0, offsetTop: 0 };
    if (!isRectInsideViewport(host.getBoundingClientRect(), vp, 160, 48)) {
      destroy();
      return false;
    }
    const hit = typeof document.elementsFromPoint === 'function'
      ? document.elementsFromPoint(ev.clientX, ev.clientY)
      : [];
    return isTopmostAtPoint(hit, host);
  };

  const enforceCap = (): void => {
    while (entries.length >= MAX_STACK_ITEMS) {
      removeEntry(entries[0]!.key);
    }
  };

  const showPrompt = (
    attemptId: string,
    kind: AutoSavePromptKind,
    hostName: string,
    folderName?: string,
  ): void => {
    if (!ensureHost() || !stackEl || !host) return;
    const key = `prompt:${attemptId}`;
    removeEntry(key);
    enforceCap();

    const dwell = createDwellGuard();
    const card = document.createElement('div');
    card.className = 'nk-card';
    card.setAttribute('role', 'group');
    card.setAttribute('aria-label', promptTitleFor(kind, hostName));
    card.setAttribute('data-dwell', '1');
    card.setAttribute('inert', '');

    const plate = document.createElement('div');
    plate.className = 'nk-plate';
    const tile = document.createElement('span');
    tile.className = 'nk-tile';
    tile.setAttribute('aria-hidden', 'true');
    tile.textContent = (hostName.trim()[0] || 'N').toUpperCase();
    plate.appendChild(tile);

    const hdTx = document.createElement('div');
    hdTx.className = 'nk-hd-tx';
    const title = document.createElement('div');
    title.className = 'nk-title';
    title.textContent = promptHeaderFor(kind);
    const subHost = document.createElement('div');
    subHost.className = 'nk-host';
    subHost.textContent = hostName;
    hdTx.appendChild(title);
    hdTx.appendChild(subHost);
    plate.appendChild(hdTx);

    const wireBtn = (btn: HTMLButtonElement, choice: AutoSaveChoice): HTMLButtonElement => {
      btn.type = 'button';
      btn.addEventListener('pointerdown', (ev) => {
        if (!ev.isTrusted || !dwell.isReady()) {
          ev.preventDefault();
          ev.stopPropagation();
        }
      });
      btn.addEventListener('click', (ev) => {
        ev.preventDefault();
        ev.stopPropagation();
        if (!verifySafe(ev, dwell)) return;
        removeEntry(key);
        onChoice(attemptId, choice);
      });
      return btn;
    };

    const closeBtn = document.createElement('button');
    closeBtn.className = 'nk-x';
    closeBtn.setAttribute('aria-label', 'Dismiss');
    closeBtn.title = 'Dismiss';
    closeBtn.textContent = '×';
    wireBtn(closeBtn, 'dismiss');
    plate.appendChild(closeBtn);
    card.appendChild(plate);

    const body = document.createElement('div');
    body.className = 'nk-body';

    const meta = document.createElement('div');
    meta.className = 'nk-meta';
    meta.textContent = promptStatusFor(kind);
    body.appendChild(meta);

    const trimmedFolder = typeof folderName === 'string' ? folderName.trim() : '';
    if (trimmedFolder) {
      const fSlot = document.createElement('div');
      fSlot.className = 'nk-folder';
      const label = document.createTextNode('Folder: ');
      const strong = document.createElement('b');
      strong.textContent = trimmedFolder;
      fSlot.appendChild(label);
      fSlot.appendChild(strong);
      body.appendChild(fSlot);
    }

    const btns = document.createElement('div');
    btns.className = 'nk-btns';
    const primary = document.createElement('button');
    primary.className = 'nk-btn primary';
    primary.textContent = kind === 'update' ? 'Update' : 'Save';
    wireBtn(primary, 'save');
    const editBtn = document.createElement('button');
    editBtn.className = 'nk-btn';
    editBtn.textContent = 'Edit';
    wireBtn(editBtn, 'edit');
    btns.appendChild(primary);
    btns.appendChild(editBtn);
    body.appendChild(btns);

    const subActs = document.createElement('div');
    subActs.className = 'nk-sub';
    const neverBtn = document.createElement('button');
    neverBtn.className = 'nk-link';
    neverBtn.textContent = 'Never for this site';
    wireBtn(neverBtn, 'never');
    const notNowBtn = document.createElement('button');
    notNowBtn.className = 'nk-link';
    notNowBtn.textContent = 'Not now';
    wireBtn(notNowBtn, 'dismiss');
    subActs.appendChild(neverBtn);
    subActs.appendChild(notNowBtn);
    body.appendChild(subActs);

    card.appendChild(body);
    stackEl.appendChild(card);

    if (!checkAncestors(host)) {
      removeEntry(key);
      destroy();
      return;
    }
    dwell.reset();
    const entry: ToastEntry = {
      key,
      attemptId,
      kind: 'prompt',
      el: card,
      dwell,
      dwellTimer: null,
      toastTimer: null,
    };
    const unlock = (): void => {
      entry.dwellTimer = null;
      if (!card.isConnected) return;
      const rem = dwell.remainingMs();
      if (rem > 0) {
        entry.dwellTimer = window.setTimeout(unlock, rem);
        return;
      }
      card.removeAttribute('data-dwell');
      card.removeAttribute('inert');
    };
    entry.dwellTimer = window.setTimeout(unlock, INLINE_DWELL_MS);
    entries.push(entry);
  };

  const showSaved = (outcome: AutoSaveSaveOutcome, attemptId?: string): void => {
    if (!ensureHost() || !stackEl) return;
    if (attemptId) removeEntry(`prompt:${attemptId}`);
    const key = `saved:${attemptId ?? randomId()}`;
    removeEntry(key);
    enforceCap();

    const toast = document.createElement('div');
    toast.className = 'nk-toast';
    toast.setAttribute('role', 'status');
    toast.setAttribute('aria-live', 'polite');

    if (outcome === 'saved' || outcome === 'updated') {
      const dot = document.createElement('span');
      dot.className = 'nk-saved-dot';
      dot.setAttribute('aria-hidden', 'true');
      dot.textContent = '✓';
      toast.appendChild(dot);
    }

    const msg = document.createElement('span');
    msg.textContent = savedOutcomeMessage(outcome);
    toast.appendChild(msg);
    stackEl.appendChild(toast);

    const entry: ToastEntry = {
      key,
      attemptId: attemptId ?? null,
      kind: 'saved',
      el: toast,
      dwell: null,
      dwellTimer: null,
      toastTimer: null,
    };
    entry.toastTimer = window.setTimeout(() => {
      removeEntry(key);
    }, 2600);
    entries.push(entry);
  };

  return { showPrompt, showSaved, hide: destroy, getHost: () => host };
}

function start(): void {
  if (typeof window === 'undefined' || window.top !== window) return;
  const g = globalThis as Record<symbol, boolean | undefined>;
  if (g[GUARD_KEY]) return;
  const runtime = getRuntime();
  if (!runtime?.connect) return;
  g[GUARD_KEY] = true;

  const docId = randomId();
  const hadRuntimeId = Boolean(runtime.id);
  const deduper = createSubmitDeduper(SUBMIT_DEDUPE_MS);
  let formKeys = new WeakMap<Element, string>();
  let lastRoute = window.location.href;
  let attachedNavigation: {
    addEventListener?(type: string, cb: () => void): void;
    removeEventListener?(type: string, cb: () => void): void;
  } | null = null;

  let port: MinimalPort | null = null;
  let destroyed = false;
  let enabled = false;
  let neverSave = false;
  let locked = true;
  let listenersInstalled = false;
  let pendingReconnectAttempt: {
    attemptId: string;
    origin: string;
    url: string;
    actionHint: AutoSaveActionHint;
    isSpa: boolean;
    username: string;
    password: string;
    newPassword?: string;
    pwInputs: HTMLInputElement[];
  } | null = null;
  let pendingReconnectTimer: number | null = null;
  const PENDING_RECONNECT_TTL_MS = 5000;

  const clearPendingReconnect = (): void => {
    if (pendingReconnectTimer !== null) {
      window.clearTimeout(pendingReconnectTimer);
      pendingReconnectTimer = null;
    }
    pendingReconnectAttempt = null;
  };

  // Bounded observer state (active ONLY while an attempt is pending).
  let pendingAttemptId: string | null = null;
  let pendingStartUrl = '';
  let pendingStartAt = 0;
  let pendingDeadlineAt = 0;
  let pendingPwInputs: HTMLInputElement[] = [];
  let observeTimer: number | null = null;
  let observeDebounceTimer: number | null = null;
  let observeObserver: MutationObserver | null = null;

  const consumeLastError = (): void => {
    const gErr = globalThis as { chrome?: { runtime?: { lastError?: unknown } }; browser?: { runtime?: { lastError?: unknown } } };
    void gErr.chrome?.runtime?.lastError;
    void gErr.browser?.runtime?.lastError;
  };

  const isContextAlive = (): boolean => {
    const rt = getRuntime();
    if (!rt?.connect) return false;
    if (hadRuntimeId && !rt.id) return false;
    return true;
  };

  const send = (msg: AutoSaveToBgMessage): void => {
    try {
      port?.postMessage(msg);
    } catch {
      consumeLastError();
      // Port disconnected; disconnect handling runs from onDisconnect.
    }
  };

  const promptUi = createPromptUi((attemptId, choice) => {
    send({ t: 'choice', attemptId, choice });
  });

  const ownHosts = (): ReadonlySet<Element> | undefined => {
    const h = promptUi.getHost();
    return h ? new Set([h]) : undefined;
  };

  const formKeyFor = (container: Element): string => {
    let k = formKeys.get(container);
    if (!k) {
      k = randomId();
      formKeys.set(container, k);
    }
    return k;
  };

  const stopObserving = (): void => {
    if (observeTimer !== null) {
      window.clearInterval(observeTimer);
      observeTimer = null;
    }
    if (observeDebounceTimer !== null) {
      window.clearTimeout(observeDebounceTimer);
      observeDebounceTimer = null;
    }
    observeObserver?.disconnect();
    observeObserver = null;
    pendingAttemptId = null;
    pendingStartUrl = '';
    pendingStartAt = 0;
    pendingDeadlineAt = 0;
    pendingPwInputs = [];
  };

  const emitObserve = (): void => {
    if (!pendingAttemptId || !port) {
      stopObserving();
      return;
    }
    lastRoute = window.location.href;
    const now = Date.now();
    if (now >= pendingDeadlineAt) {
      send({
        t: 'observe',
        attemptId: pendingAttemptId,
        docId,
        url: window.location.href,
        passwordGone: false,
        hasErrorIndicator: false,
        hasOtpChallenge: false,
        urlChanged: window.location.href !== pendingStartUrl,
        passwordCleared: false,
      });
      stopObserving();
      return;
    }
    const passwordGone =
      pendingPwInputs.length > 0 &&
      pendingPwInputs.every((inp) => !inp.isConnected || !isInputVisible(inp));
    const passwordCleared =
      pendingPwInputs.length > 0 &&
      pendingPwInputs.every((inp) => inp.isConnected && isInputVisible(inp) && inp.value.length === 0);
    const { hasOtpChallenge } = detectPageSignals(document, ownHosts());
    if (hasOtpChallenge && pendingDeadlineAt < pendingStartAt + OTP_DEFER_MS) {
      pendingDeadlineAt = pendingStartAt + OTP_DEFER_MS;
    }
    const hasErrorIndicator = detectErrorIndicator(document, ownHosts());
    const urlChanged = window.location.href !== pendingStartUrl;

    send({
      t: 'observe',
      attemptId: pendingAttemptId,
      docId,
      url: window.location.href,
      passwordGone,
      hasErrorIndicator,
      hasOtpChallenge,
      urlChanged,
      passwordCleared,
    });
  };

  function onObserveEvent(): void {
    if (!pendingAttemptId || observeDebounceTimer !== null) return;
    observeDebounceTimer = window.setTimeout(() => {
      observeDebounceTimer = null;
      emitObserve();
    }, OBSERVE_DEBOUNCE_MS);
  }

  const startObserving = (attemptId: string, pwInputs: HTMLInputElement[]): void => {
    stopObserving();
    pendingAttemptId = attemptId;
    pendingStartUrl = window.location.href;
    lastRoute = pendingStartUrl;
    pendingStartAt = Date.now();
    pendingDeadlineAt = pendingStartAt + CONFIRM_SPA_MS;
    pendingPwInputs = pwInputs;
    if (document.body) {
      observeObserver = new MutationObserver(() => onObserveEvent());
      observeObserver.observe(document.body, { childList: true, subtree: true });
    }
    observeTimer = window.setInterval(() => emitObserve(), OBSERVE_POLL_MS);
  };

  const handleRouteTransition = (nextRoute: string): void => {
    lastRoute = nextRoute;
    if (pendingAttemptId) {
      onObserveEvent();
      return;
    }
    deduper.clear();
    formKeys = new WeakMap<Element, string>();
  };

  const checkRouteChange = (): void => {
    const href = window.location.href;
    if (href === lastRoute) return;
    handleRouteTransition(href);
  };

  const onRouteChange = (): void => {
    handleRouteTransition(window.location.href);
  };

  const getNavigation = () => {
    try {
      const nav = (window as unknown as {
        navigation?: {
          addEventListener?(type: string, cb: () => void): void;
          removeEventListener?(type: string, cb: () => void): void;
        };
      }).navigation;
      return nav && typeof nav.addEventListener === 'function' ? nav : null;
    } catch {
      return null;
    }
  };

  const handleCandidateContainer = (container: Element, isSpa: boolean): void => {
    if (port && (!enabled || neverSave || locked)) return;
    const key = formKeyFor(container);
    if (!deduper.shouldProcess(key)) return;

    const inputs = collectScopedInputs(container, ownHosts());
    if (inputs.length === 0) return;
    const fields: AutoSaveFieldInput[] = [];
    const pwInputs: HTMLInputElement[] = [];
    for (const inp of inputs) {
      const snap = snapshotInputElement(inp);
      if (!snap) continue;
      if (snap.inputType.toLowerCase() === 'password' && !snap.hidden) {
        pwInputs.push(inp);
      }
      fields.push({ snapshot: snap, value: inp.value });
    }
    if (pwInputs.length === 0) return;

    const formMethod = container instanceof HTMLFormElement ? getAttr(container, 'method') : '';
    const formRole = getAttr(container, 'role');
    const result = classifySubmissionForm(fields, { formMethod, formRole });
    if (!result.ok) return;

    const attemptId = randomId();
    if (!port) {
      clearPendingReconnect();
      pendingReconnectAttempt = {
        attemptId,
        origin: window.location.origin,
        url: window.location.href,
        actionHint: result.actionHint,
        isSpa,
        username: result.username,
        password: result.password,
        ...(result.newPassword !== undefined ? { newPassword: result.newPassword } : {}),
        pwInputs,
      };
      pendingReconnectTimer = window.setTimeout(() => {
        clearPendingReconnect();
      }, PENDING_RECONNECT_TTL_MS);
      connectPort();
      return;
    }
    send({
      t: 'attempt',
      attemptId,
      docId,
      origin: window.location.origin,
      url: window.location.href,
      actionHint: result.actionHint,
      isSpa,
      username: result.username,
      password: result.password,
      ...(result.newPassword !== undefined ? { newPassword: result.newPassword } : {}),
    });
    startObserving(attemptId, pwInputs);
  };

  const onSubmit = (ev: SubmitEvent): void => {
    checkRouteChange();
    if (!ev.isTrusted || (port && (!enabled || neverSave || locked))) return;
    const hosts = ownHosts();
    const target = resolveEventTargetElement(ev, hosts);
    const container = findContainer(target, hosts);
    if (!container) return;
    handleCandidateContainer(container, false);
  };

  const onClick = (ev: MouseEvent): void => {
    checkRouteChange();
    if (!ev.isTrusted || (port && (!enabled || neverSave || locked))) return;
    const hosts = ownHosts();
    const target = resolveEventTargetElement(ev, hosts);
    if (!target) return;
    const btn = Element.prototype.closest.call(
      target,
      'button, input[type="submit"], input[type="image"], [role="button"]',
    );
    if (!btn) return;
    const container = findContainer(btn, hosts);
    if (!container) return;
    const label =
      (btn instanceof HTMLInputElement ? btn.value : btn.textContent ?? '') +
      ' ' +
      getAttr(btn, 'aria-label');
    const isSubmitBtn =
      (btn instanceof HTMLInputElement && (btn.type === 'submit' || btn.type === 'image')) ||
      (btn instanceof HTMLButtonElement && btn.type !== 'button' && btn.type !== 'reset');
    if (!isSubmitBtn && !isSubmitLikeText(label)) return;
    handleCandidateContainer(container, true);
  };

  const onKeyDown = (ev: KeyboardEvent): void => {
    checkRouteChange();
    if (!ev.isTrusted || ev.key !== 'Enter' || ev.repeat) return;
    if (port && (!enabled || neverSave || locked)) return;
    const hosts = ownHosts();
    const rawTarget = resolveEventTargetElement(ev, hosts);
    const target = rawTarget instanceof HTMLInputElement ? rawTarget : null;
    if (!target || target.type.toLowerCase() !== 'password') return;
    const container = findContainer(target, hosts);
    if (!container) return;
    handleCandidateContainer(container, true);
  };

  const installListeners = (): void => {
    if (listenersInstalled) return;
    document.addEventListener('submit', onSubmit, { capture: true, passive: true });
    document.addEventListener('click', onClick, { capture: true, passive: true });
    document.addEventListener('keydown', onKeyDown, { capture: true, passive: true });
    document.addEventListener('focusin', checkRouteChange, { capture: true, passive: true });
    document.addEventListener('input', checkRouteChange, { capture: true, passive: true });
    window.addEventListener('popstate', onRouteChange);
    window.addEventListener('hashchange', onRouteChange);
    window.addEventListener('pageshow', onRouteChange);
    const nav = getNavigation();
    if (nav) {
      nav.addEventListener?.('navigatesuccess', onRouteChange);
      nav.addEventListener?.('currententrychange', onRouteChange);
      attachedNavigation = nav;
    }
    listenersInstalled = true;
  };

  const removeListeners = (): void => {
    if (!listenersInstalled) return;
    document.removeEventListener('submit', onSubmit, { capture: true });
    document.removeEventListener('click', onClick, { capture: true });
    document.removeEventListener('keydown', onKeyDown, { capture: true });
    document.removeEventListener('focusin', checkRouteChange, { capture: true });
    document.removeEventListener('input', checkRouteChange, { capture: true });
    window.removeEventListener('popstate', onRouteChange);
    window.removeEventListener('hashchange', onRouteChange);
    window.removeEventListener('pageshow', onRouteChange);
    if (attachedNavigation) {
      attachedNavigation.removeEventListener?.('navigatesuccess', onRouteChange);
      attachedNavigation.removeEventListener?.('currententrychange', onRouteChange);
      attachedNavigation = null;
    }
    listenersInstalled = false;
  };

  const onBfcacheRestore = (ev: PageTransitionEvent): void => {
    if (!ev.persisted) return;
    window.removeEventListener('pageshow', onBfcacheRestore);
    delete g[GUARD_KEY];
    start();
  };

  const teardown = (): void => {
    if (destroyed) return;
    destroyed = true;
    removeListeners();
    stopObserving();
    promptUi.hide();
    deduper.clear();
    clearPendingReconnect();
    enabled = false;
    neverSave = false;
    locked = true;
    const p = port;
    port = null;
    window.removeEventListener('pagehide', onPageHide);
    window.removeEventListener('pageshow', onBfcacheRestore);
    delete g[GUARD_KEY];
    try {
      p?.disconnect();
    } catch {
      consumeLastError();
    }
  };

  const handleDisconnect = (): void => {
    port = null;
    stopObserving();
    promptUi.hide();
    deduper.clear();
    clearPendingReconnect();
    enabled = false;
    neverSave = false;
    locked = true;
    if (!isContextAlive()) {
      teardown();
    }
    // Context alive (MV3 SW idle sleep): keep page listeners so the next submit reconnects.
  };

  const onPageHide = (ev?: PageTransitionEvent): void => {
    const persisted = Boolean(ev?.persisted);
    send({ t: 'pagehide', docId, url: window.location.href });
    teardown();
    if (persisted) {
      window.addEventListener('pageshow', onBfcacheRestore);
    }
  };

  const handlePortMessage = (raw: unknown): void => {
    if (!raw || typeof raw !== 'object') return;
    const msg = raw as BgToAutoSaveMessage;
    if (msg.t === 'state') {
      enabled = Boolean(msg.enabled);
      neverSave = Boolean(msg.neverSave);
      locked = Boolean(msg.locked);
      const queued = pendingReconnectAttempt;
      clearPendingReconnect();
      if (enabled && !neverSave && !locked) {
        installListeners();
        if (queued && queued.origin === window.location.origin) {
          send({
            t: 'attempt',
            attemptId: queued.attemptId,
            docId,
            origin: queued.origin,
            url: queued.url,
            actionHint: queued.actionHint,
            isSpa: queued.isSpa,
            username: queued.username,
            password: queued.password,
            ...(queued.newPassword !== undefined ? { newPassword: queued.newPassword } : {}),
          });
          startObserving(queued.attemptId, queued.pwInputs);
        }
      } else {
        removeListeners();
        stopObserving();
        promptUi.hide();
      }
    } else if (msg.t === 'decision') {
      if (pendingAttemptId === msg.attemptId && msg.outcome !== 'otp-defer') {
        stopObserving();
      } else if (pendingAttemptId === msg.attemptId && msg.outcome === 'otp-defer') {
        pendingDeadlineAt = pendingStartAt + OTP_DEFER_MS;
      }
    } else if (msg.t === 'prompt') {
      stopObserving();
      if (enabled && !neverSave && !locked && !document.hidden) {
        promptUi.showPrompt(msg.attemptId, msg.kind, msg.host, msg.folderName);
      }
    } else if (msg.t === 'saved') {
      promptUi.showSaved(msg.outcome, msg.attemptId);
    } else if (msg.t === 'close') {
      onPageHide();
    }
  };

  function connectPort(): boolean {
    if (destroyed || port) return Boolean(port);
    const rt = getRuntime();
    if (!rt?.connect || (hadRuntimeId && !rt.id)) {
      teardown();
      return false;
    }
    let nextPort: MinimalPort;
    try {
      nextPort = rt.connect({ name: AUTOSAVE_PORT });
    } catch {
      teardown();
      return false;
    }
    port = nextPort;
    nextPort.onMessage.addListener((raw) => {
      if (port !== nextPort || destroyed) return;
      handlePortMessage(raw);
    });
    nextPort.onDisconnect.addListener(() => {
      consumeLastError();
      if (port !== nextPort || destroyed) return;
      handleDisconnect();
    });
    const signals = detectPageSignals(document, ownHosts());
    send({
      t: 'hello',
      docId,
      origin: window.location.origin,
      url: window.location.href,
      hasVisiblePassword: signals.hasVisiblePassword,
      hasOtpChallenge: signals.hasOtpChallenge,
    });
    return true;
  }

  window.addEventListener('pagehide', onPageHide);
  connectPort();
}

start();
