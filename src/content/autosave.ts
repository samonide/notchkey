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
  type BgToAutoSaveMessage,
  type AutoSaveToBgMessage,
} from '../types/autosave.js';
import { classifyField, snapshotInputElement, type FieldSnapshot } from './field-policy.js';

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
      }
    } else if (msg.t === 'decision') {
      if (pendingAttemptId === msg.attemptId && msg.outcome !== 'otp-defer') {
        stopObserving();
      } else if (pendingAttemptId === msg.attemptId && msg.outcome === 'otp-defer') {
        pendingDeadlineAt = pendingStartAt + OTP_DEFER_MS;
      }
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
