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

function collectScopedInputs(root: Element): HTMLInputElement[] {
  const out: HTMLInputElement[] = [];
  if (root instanceof HTMLFormElement) {
    const getter = Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, 'elements')?.get;
    const els: ArrayLike<Element> = getter
      ? (getter.call(root) as ArrayLike<Element>)
      : Element.prototype.querySelectorAll.call(root, 'input');
    for (let i = 0; i < els.length && out.length < MAX_FORM_INPUTS; i++) {
      const n = els[i];
      if (n && n.tagName.toLowerCase() === 'input') out.push(n as HTMLInputElement);
    }
    return out;
  }
  const nodes = Element.prototype.querySelectorAll.call(root, 'input');
  for (let i = 0; i < nodes.length && out.length < MAX_FORM_INPUTS; i++) {
    const n = nodes[i];
    if (n) out.push(n as HTMLInputElement);
  }
  return out;
}

function findContainer(el: Element | null): Element | null {
  if (!el) return null;
  if (el instanceof HTMLFormElement) return el;
  if (el instanceof HTMLInputElement && el.form) return el.form;
  const closestForm = Element.prototype.closest.call(el, 'form,[role="form"]');
  if (closestForm) return closestForm;
  let cur: Element | null = el.parentElement;
  for (let i = 0; i < 3 && cur; i++) {
    if (cur.tagName === 'BODY' || cur.tagName === 'HTML') break;
    if (Element.prototype.querySelector.call(cur, 'input[type="password"]')) return cur;
    cur = cur.parentElement;
  }
  return null;
}

function isInputVisible(el: HTMLInputElement): boolean {
  if (el.hidden || el.disabled) return false;
  const cs = window.getComputedStyle(el);
  if (cs.display === 'none' || cs.visibility === 'hidden' || cs.opacity === '0') return false;
  const r = el.getBoundingClientRect();
  return r.width > 0 && r.height > 0;
}

function detectPageSignals(): { hasVisiblePassword: boolean; hasOtpChallenge: boolean } {
  const pwNodes = document.querySelectorAll('input[type="password"]');
  let hasVisiblePassword = false;
  for (let i = 0; i < pwNodes.length; i++) {
    if (isInputVisible(pwNodes[i] as HTMLInputElement)) {
      hasVisiblePassword = true;
      break;
    }
  }
  let hasOtpInput = false;
  let hasDigitCodeInput = false;
  const otpNode = document.querySelector('input[autocomplete~="one-time-code"]');
  if (otpNode && isInputVisible(otpNode as HTMLInputElement)) hasOtpInput = true;
  if (!hasOtpInput) {
    const codeNodes = document.querySelectorAll('input[inputmode="numeric"], input[maxlength="6"], input[maxlength="8"]');
    for (let i = 0; i < codeNodes.length && i < 8; i++) {
      const inp = codeNodes[i] as HTMLInputElement;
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
      url: window.location.href,
      hasOtpInput,
      hasDigitCodeInput,
    }),
  };
}

function detectErrorIndicator(): boolean {
  const nodes = document.querySelectorAll('[role="alert"], [aria-live="assertive"]');
  for (let i = 0; i < nodes.length && i < 8; i++) {
    const el = nodes[i] as HTMLElement;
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

function buildPromptStyles(): string {
  return `
:host, *, *::before, *::after {
  all: initial;
  box-sizing: border-box;
  font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  -webkit-font-smoothing: antialiased;
}
.nk-card {
  display: flex;
  flex-direction: column;
  width: 280px;
  gap: 10px;
  padding: 12px 14px;
  border-radius: 10px;
  border: 1px solid rgba(30, 29, 25, 0.22);
  background: #fbfaf7;
  color: #1e1d19;
  box-shadow: 0 10px 28px rgba(0, 0, 0, 0.2);
}
.nk-title {
  font-size: 13px;
  font-weight: 600;
  line-height: 18px;
  overflow-wrap: anywhere;
}
.nk-btns {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}
.nk-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  padding: 6px 10px;
  border-radius: 6px;
  border: 1px solid rgba(30, 29, 25, 0.2);
  background: #f2efe8;
  color: #1e1d19;
  font-size: 12px;
  font-weight: 600;
  line-height: 16px;
  cursor: pointer;
}
.nk-btn:hover {
  background: #e7e3d9;
}
.nk-btn.primary {
  background: #1e1d19;
  color: #fbfaf7;
  border-color: #1e1d19;
}
.nk-btn.primary:hover {
  background: #31302a;
}
.nk-btn:focus-visible {
  outline: 2px solid #1e1d19;
  outline-offset: 2px;
}
.nk-card[data-dwell="1"] .nk-btn {
  pointer-events: none;
  opacity: 0.7;
  cursor: default;
}
.nk-toast {
  padding: 8px 12px;
  border-radius: 8px;
  border: 1px solid rgba(30, 29, 25, 0.2);
  background: #1e1d19;
  color: #fbfaf7;
  font-size: 12px;
  font-weight: 600;
  line-height: 16px;
  box-shadow: 0 6px 18px rgba(0, 0, 0, 0.2);
  pointer-events: none;
}
@media (prefers-color-scheme: dark) {
  .nk-card {
    background: #1f1e1b;
    color: #f4f2ec;
    border-color: rgba(244, 242, 236, 0.22);
  }
  .nk-btn {
    background: #2b2925;
    color: #f4f2ec;
    border-color: rgba(244, 242, 236, 0.22);
  }
  .nk-btn:hover {
    background: #38352f;
  }
  .nk-btn.primary {
    background: #f4f2ec;
    color: #1e1d19;
    border-color: #f4f2ec;
  }
  .nk-toast {
    background: #f4f2ec;
    color: #1e1d19;
  }
}
`.trim();
}

function createPromptUi(onChoice: (attemptId: string, choice: AutoSaveChoice) => void) {
  let host: HTMLElement | null = null;
  let shadow: ShadowRoot | null = null;
  let cardEl: HTMLDivElement | null = null;
  let hostObserver: MutationObserver | null = null;
  let applyingOwnStyle = false;
  let activeAttemptId: string | null = null;
  let dwellTimer: number | null = null;
  let toastTimer: number | null = null;
  const dwell = createDwellGuard();

  const clearTimers = (): void => {
    if (dwellTimer !== null) {
      window.clearTimeout(dwellTimer);
      dwellTimer = null;
    }
    if (toastTimer !== null) {
      window.clearTimeout(toastTimer);
      toastTimer = null;
    }
  };

  const destroy = (): void => {
    clearTimers();
    hostObserver?.disconnect();
    hostObserver = null;
    document.removeEventListener('keydown', onKeyDown, { capture: true });
    host?.remove();
    host = null;
    shadow = null;
    cardEl = null;
    activeAttemptId = null;
  };

  const onKeyDown = (ev: KeyboardEvent): void => {
    if (!ev.isTrusted || ev.key !== 'Escape' || !activeAttemptId) return;
    ev.preventDefault();
    const id = activeAttemptId;
    destroy();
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

  const createHost = (): boolean => {
    destroy();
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
    shadow = sr;
    return true;
  };

  const verifySafe = (ev: MouseEvent): boolean => {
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

  const showPrompt = (attemptId: string, kind: AutoSavePromptKind, hostName: string): void => {
    if (!createHost() || !shadow || !host) return;
    activeAttemptId = attemptId;
    const card = document.createElement('div');
    card.className = 'nk-card';
    card.setAttribute('role', 'dialog');
    card.setAttribute('aria-label', 'notchkey save password');
    card.setAttribute('data-dwell', '1');
    card.setAttribute('inert', '');

    const title = document.createElement('div');
    title.className = 'nk-title';
    title.textContent = promptTitleFor(kind, hostName);
    card.appendChild(title);

    const btns = document.createElement('div');
    btns.className = 'nk-btns';
    const makeBtn = (label: string, choice: AutoSaveChoice, primary = false) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = primary ? 'nk-btn primary' : 'nk-btn';
      b.textContent = label;
      b.addEventListener('pointerdown', (ev) => {
        if (!ev.isTrusted || !dwell.isReady()) {
          ev.preventDefault();
          ev.stopPropagation();
        }
      });
      b.addEventListener('click', (ev) => {
        ev.preventDefault();
        ev.stopPropagation();
        if (!verifySafe(ev)) return;
        const id = activeAttemptId;
        destroy();
        if (id) onChoice(id, choice);
      });
      return b;
    };
    btns.appendChild(makeBtn(kind === 'update' ? 'Update' : 'Save', 'save', true));
    btns.appendChild(makeBtn('Never for this site', 'never'));
    btns.appendChild(makeBtn('Not now', 'dismiss'));
    card.appendChild(btns);

    shadow.appendChild(card);
    cardEl = card;
    if (!checkAncestors(host)) {
      destroy();
      return;
    }
    dwell.reset();
    dwellTimer = window.setTimeout(() => {
      dwellTimer = null;
      if (cardEl && dwell.isReady()) {
        cardEl.removeAttribute('data-dwell');
        cardEl.removeAttribute('inert');
      }
    }, INLINE_DWELL_MS);
    document.addEventListener('keydown', onKeyDown, { capture: true });
  };

  const showSaved = (outcome: AutoSaveSaveOutcome): void => {
    if (!createHost() || !shadow) return;
    const toast = document.createElement('div');
    toast.className = 'nk-toast';
    toast.setAttribute('role', 'status');
    toast.textContent = savedOutcomeMessage(outcome);
    shadow.appendChild(toast);
    toastTimer = window.setTimeout(() => {
      destroy();
    }, 2600);
  };

  return { showPrompt, showSaved, hide: destroy };
}

function start(): void {
  if (typeof window === 'undefined' || window.top !== window) return;
  const g = globalThis as Record<symbol, boolean | undefined>;
  if (g[GUARD_KEY]) return;
  const runtime = getRuntime();
  if (!runtime?.connect) return;
  g[GUARD_KEY] = true;

  const docId = randomId();
  const deduper = createSubmitDeduper(SUBMIT_DEDUPE_MS);
  const formKeys = new WeakMap<Element, string>();

  let port: MinimalPort | null = null;
  let enabled = false;
  let neverSave = false;
  let locked = true;
  let listenersInstalled = false;

  // Bounded observer state (active ONLY while an attempt is pending).
  let pendingAttemptId: string | null = null;
  let pendingStartUrl = '';
  let pendingStartAt = 0;
  let pendingDeadlineAt = 0;
  let pendingPwInputs: HTMLInputElement[] = [];
  let observeTimer: number | null = null;
  let observeDebounceTimer: number | null = null;
  let observeObserver: MutationObserver | null = null;

  const send = (msg: AutoSaveToBgMessage): void => {
    try {
      port?.postMessage(msg);
    } catch {
      // Port disconnected; teardown runs from onDisconnect.
    }
  };

  const promptUi = createPromptUi((attemptId, choice) => {
    send({ t: 'choice', attemptId, choice });
  });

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
    window.removeEventListener('popstate', onObserveEvent);
    window.removeEventListener('hashchange', onObserveEvent);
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
    const { hasOtpChallenge } = detectPageSignals();
    if (hasOtpChallenge && pendingDeadlineAt < pendingStartAt + OTP_DEFER_MS) {
      pendingDeadlineAt = pendingStartAt + OTP_DEFER_MS;
    }
    const hasErrorIndicator = detectErrorIndicator();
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
    pendingStartAt = Date.now();
    pendingDeadlineAt = pendingStartAt + CONFIRM_SPA_MS;
    pendingPwInputs = pwInputs;
    window.addEventListener('popstate', onObserveEvent);
    window.addEventListener('hashchange', onObserveEvent);
    if (document.body) {
      observeObserver = new MutationObserver(() => onObserveEvent());
      observeObserver.observe(document.body, { childList: true, subtree: true });
    }
    observeTimer = window.setInterval(() => emitObserve(), OBSERVE_POLL_MS);
  };

  const handleCandidateContainer = (container: Element, isSpa: boolean): void => {
    if (!enabled || neverSave || locked || !port) return;
    const key = formKeyFor(container);
    if (!deduper.shouldProcess(key)) return;

    const inputs = collectScopedInputs(container);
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

    const formMethod = container instanceof HTMLFormElement ? getAttr(container, 'method') : '';
    const formRole = getAttr(container, 'role');
    const result = classifySubmissionForm(fields, { formMethod, formRole });
    if (!result.ok) return;

    const attemptId = randomId();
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
    if (!ev.isTrusted || !enabled || neverSave || locked) return;
    const target = ev.target instanceof Element ? ev.target : null;
    const container = findContainer(target);
    if (!container) return;
    handleCandidateContainer(container, false);
  };

  const onClick = (ev: MouseEvent): void => {
    if (!ev.isTrusted || !enabled || neverSave || locked) return;
    const target = ev.target instanceof Element ? ev.target : null;
    if (!target) return;
    const btn = Element.prototype.closest.call(
      target,
      'button, input[type="submit"], input[type="image"], [role="button"]',
    );
    if (!btn) return;
    const container = findContainer(btn);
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
    if (!ev.isTrusted || ev.key !== 'Enter' || ev.repeat) return;
    if (!enabled || neverSave || locked) return;
    const target = ev.target instanceof HTMLInputElement ? ev.target : null;
    if (!target || target.type.toLowerCase() !== 'password') return;
    const container = findContainer(target);
    if (!container) return;
    handleCandidateContainer(container, true);
  };

  const installListeners = (): void => {
    if (listenersInstalled) return;
    document.addEventListener('submit', onSubmit, { capture: true, passive: true });
    document.addEventListener('click', onClick, { capture: true, passive: true });
    document.addEventListener('keydown', onKeyDown, { capture: true, passive: true });
    listenersInstalled = true;
  };

  const removeListeners = (): void => {
    if (!listenersInstalled) return;
    document.removeEventListener('submit', onSubmit, { capture: true });
    document.removeEventListener('click', onClick, { capture: true });
    document.removeEventListener('keydown', onKeyDown, { capture: true });
    listenersInstalled = false;
  };

  const teardown = (): void => {
    removeListeners();
    stopObserving();
    promptUi.hide();
    deduper.clear();
    enabled = false;
    neverSave = false;
    locked = true;
    port = null;
    window.removeEventListener('pagehide', onPageHide);
  };

  const onPageHide = (): void => {
    send({ t: 'pagehide', docId, url: window.location.href });
    const p = port;
    teardown();
    try {
      p?.disconnect();
    } catch {}
  };

  try {
    port = runtime.connect({ name: AUTOSAVE_PORT });
  } catch {
    g[GUARD_KEY] = undefined;
    return;
  }

  port.onMessage.addListener((raw) => {
    if (!raw || typeof raw !== 'object') return;
    const msg = raw as BgToAutoSaveMessage;
    if (msg.t === 'state') {
      enabled = Boolean(msg.enabled);
      neverSave = Boolean(msg.neverSave);
      locked = Boolean(msg.locked);
      if (enabled && !neverSave && !locked) {
        installListeners();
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
        promptUi.showPrompt(msg.attemptId, msg.kind, msg.host);
      }
    } else if (msg.t === 'saved') {
      promptUi.showSaved(msg.outcome);
    } else if (msg.t === 'close') {
      onPageHide();
    }
  });

  port.onDisconnect.addListener(teardown);
  window.addEventListener('pagehide', onPageHide);

  const signals = detectPageSignals();
  send({
    t: 'hello',
    docId,
    origin: window.location.origin,
    url: window.location.href,
    hasVisiblePassword: signals.hasVisiblePassword,
    hasOtpChallenge: signals.hasOtpChallenge,
  });
}

start();
