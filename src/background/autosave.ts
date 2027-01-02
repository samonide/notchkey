// Background state machine, encrypted temp drafts, and prompt/choice protocol for v2 auto-save.
// Invariants:
// - Strict sender check (top frame, HTTP(S), tab origin match, port === 'nk-autosave').
// - Candidate credentials encrypted immediately with sealForDevice('notchkey:autosave:v1:' + attemptId, ...)
//   and stored ONLY in storage.session under autoSavePending (never storage.local or OPFS).
// - Zero plaintext credentials at rest, in logs, in prompts, or in decision/result messages.
// - All saves go through save.ts's serialized autoSaveCreate / autoSaveUpdate path.

import { parsePageUrl } from '../core/url-parts.js';
import { injectScriptIntoOpenTabs } from './inline.js';
import { toArrayBuffer, utf8ToBytes } from '../crypto/bytes.js';
import type { LoginChanges } from '../crypto/save.js';
import { openForDevice, sealForDevice, type TokenBinding } from '../crypto/token.js';
import type { UnwrappedUserKey } from '../crypto/vault.js';
import type { ExtPort, TabChangeInfo, TabInfo, WebExtApi } from '../platform/ext.js';
import { LOCAL_INLINE_SETTINGS, LOCAL_SAVE_NEVER, SESSION_AUTOSAVE_HANDOFF } from '../platform/storage-keys.js';
import {
  ALARM_AUTOSAVE_SWEEP,
  AUTOSAVE_DOC_COOLDOWN_MS,
  AUTOSAVE_EDIT_TTL_MS,
  AUTOSAVE_MATCHES,
  AUTOSAVE_MAX_PASSWORD_LEN,
  AUTOSAVE_MAX_URL_LEN,
  AUTOSAVE_MAX_USERNAME_LEN,
  AUTOSAVE_PORT,
  AUTOSAVE_RATE_WINDOW_MS,
  AUTOSAVE_SCRIPT_FILE,
  AUTOSAVE_SCRIPT_ID,
  AUTOSAVE_TAB_RATE_LIMIT,
  CONFIRM_CLASSIC_MS,
  CONFIRM_SPA_MS,
  OTP_DEFER_MS,
  SAVE_NEVER_MAX,
  SESSION_AUTOSAVE_PENDING,
  TEMP_TTL_MS,
  type AutoSaveActionHint,
  type AutoSaveCandidate,
  type AutoSaveChoice,
  type AutoSaveDecision,
  type AutoSavePendingEntry,
  type AutoSaveSaveOutcome,
  type AutoSaveToBgMessage,
  type BgAutoSaveRequest,
  type BgAutoSaveResponse,
  type BgToAutoSaveMessage,
} from '../types/autosave.js';
import type { SaveResult } from '../types/messages.js';
import { inlineSiteKeyFromUrl, isSitePaused, normalizeInlineSettings, normalizeRawSiteKey } from './inline.js';
import { isAllowedContentSender } from './security.js';

const MAX_ID_LEN = 128;
const MAX_ORIGIN_LEN = 512;
const MAX_SITE_KEY_LEN = 253;
const ACTION_HINTS = new Set<AutoSaveActionHint>(['login', 'signup', 'password-change']);
const CHOICES = new Set<AutoSaveChoice>(['save', 'edit', 'never', 'dismiss']);
const OTP_URL_RE = /\/(?:2fa|mfa|verify|challenge)(?:\/|$|\?|#)/i;

export interface AutoSaveTargetCandidate {
  id: string;
  username: string;
  revisionDate: string | null;
  isShared: boolean;
  deleted: boolean;
  viewPassword: boolean;
  reprompt: boolean;
  folderName?: string;
}

export type AutoSaveTargetDecision =
  | { kind: 'save' }
  | { kind: 'update'; itemId: string; baseRevision: string; existingUsername: string }
  | { kind: 'skip'; reason: 'not_editable' | 'ambiguous' | 'no_revision' };

export async function hashFillCredentials(
  origin: string,
  username: string,
  password: string,
): Promise<string> {
  const digest = await crypto.subtle.digest(
    'SHA-256',
    toArrayBuffer(utf8ToBytes(`${origin}\0${username}\0${password}`)),
  );
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

export function normalizeSaveNeverList(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const entry of raw) {
    if (typeof entry !== 'string') continue;
    const key = entry.trim().toLowerCase();
    if (!key || key.length > MAX_SITE_KEY_LEN || seen.has(key)) continue;
    seen.add(key);
    out.push(key);
    if (out.length >= SAVE_NEVER_MAX) break;
  }
  return out;
}

export function chooseAutoSaveTarget(
  actionHint: AutoSaveActionHint,
  submittedUsername: string,
  candidates: readonly AutoSaveTargetCandidate[],
): AutoSaveTargetDecision {
  const active = candidates.filter((c) => !c.deleted);
  const editable = active.filter((c) => !c.isShared && c.viewPassword !== false && !c.reprompt);
  const norm = (s: string) => s.trim().toLowerCase();
  const userNorm = norm(submittedUsername);

  if (actionHint === 'password-change') {
    if (userNorm) {
      const allExact = active.filter((c) => norm(c.username) === userNorm);
      const editableExact = editable.filter((c) => norm(c.username) === userNorm);
      if (allExact.length > 0 && editableExact.length === 0) return { kind: 'skip', reason: 'not_editable' };
      if (editableExact.length === 1) {
        const t = editableExact[0]!;
        if (!t.revisionDate) return { kind: 'skip', reason: 'no_revision' };
        return { kind: 'update', itemId: t.id, baseRevision: t.revisionDate, existingUsername: t.username };
      }
      if (editableExact.length > 1) return { kind: 'skip', reason: 'ambiguous' };
    }
    if (active.length === 1 && editable.length === 0) return { kind: 'skip', reason: 'not_editable' };
    if (editable.length === 1) {
      const t = editable[0]!;
      if (!t.revisionDate) return { kind: 'skip', reason: 'no_revision' };
      return { kind: 'update', itemId: t.id, baseRevision: t.revisionDate, existingUsername: t.username };
    }
    return { kind: 'skip', reason: 'ambiguous' };
  }

  if (userNorm) {
    const allExact = active.filter((c) => norm(c.username) === userNorm);
    const editableExact = editable.filter((c) => norm(c.username) === userNorm);
    if (allExact.some((c) => c.isShared || c.viewPassword === false || c.reprompt)) {
      return { kind: 'skip', reason: 'not_editable' };
    }
    if (editableExact.length > 1) return { kind: 'skip', reason: 'ambiguous' };
    if (editableExact.length === 1) {
      const t = editableExact[0]!;
      if (!t.revisionDate) return { kind: 'skip', reason: 'no_revision' };
      return { kind: 'update', itemId: t.id, baseRevision: t.revisionDate, existingUsername: t.username };
    }
  }
  return { kind: 'save' };
}

export function buildAutoSaveCreateChanges(
  origin: string,
  candidate: AutoSaveCandidate,
): LoginChanges {
  const parsed = new URL(origin);
  const password = candidate.newPassword || candidate.password;
  return {
    name: parsed.hostname,
    username: candidate.username,
    password,
    uris: [{ was: null, uri: `${parsed.origin}/` }],
  };
}

export function buildAutoSaveUpdateChanges(
  actionHint: AutoSaveActionHint,
  existingUsername: string,
  candidate: AutoSaveCandidate,
): LoginChanges {
  const password = candidate.newPassword || candidate.password;
  const changes: LoginChanges = { password };
  if (actionHint === 'login' && !existingUsername && candidate.username) {
    changes.username = candidate.username;
  }
  return changes;
}

export function mapSaveResultToOutcome(
  targetKind: 'save' | 'update',
  result: SaveResult,
): AutoSaveSaveOutcome {
  if (result.kind === 'saved') return targetKind === 'update' ? 'updated' : 'saved';
  if (result.kind === 'changed') return 'conflict';
  if (result.kind === 'unsure') return 'pending';
  if (result.kind === 'notSaved' && result.reason === 'reprompt_required') return 'reprompt_required';
  return 'failed';
}

export function autoSavePurpose(attemptId: string): string {
  return `notchkey:autosave:v1:${attemptId}`;
}

export function stripFragment(rawUrl: string): string | null {
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    u.username = '';
    u.password = '';
    u.hash = '';
    return u.href;
  } catch {
    return null;
  }
}

export function isUrlChanged(attemptUrl: string, currentUrl: string): boolean {
  const a = stripFragment(attemptUrl);
  const b = stripFragment(currentUrl);
  if (!a || !b) return false;
  return a !== b;
}

export function isOtpChallengeUrl(rawUrl: string): boolean {
  try {
    return OTP_URL_RE.test(new URL(rawUrl).pathname);
  } catch {
    return OTP_URL_RE.test(rawUrl);
  }
}

function isBoundedNonEmpty(v: unknown, maxLen: number): v is string {
  return typeof v === 'string' && v.length > 0 && v.length <= maxLen;
}

function originOfUrl(cleanUrl: string): string | null {
  try {
    return new URL(cleanUrl).origin;
  } catch {
    return null;
  }
}

export function parseAutoSaveMessage(raw: unknown): AutoSaveToBgMessage | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const m = raw as Record<string, unknown>;
  switch (m.t) {
    case 'hello':
      if (
        !isBoundedNonEmpty(m.docId, MAX_ID_LEN) ||
        !isBoundedNonEmpty(m.origin, MAX_ORIGIN_LEN) ||
        !isBoundedNonEmpty(m.url, AUTOSAVE_MAX_URL_LEN) ||
        typeof m.hasVisiblePassword !== 'boolean' ||
        typeof m.hasOtpChallenge !== 'boolean'
      ) {
        return null;
      }
      return {
        t: 'hello',
        docId: m.docId,
        origin: m.origin,
        url: m.url,
        hasVisiblePassword: m.hasVisiblePassword,
        hasOtpChallenge: m.hasOtpChallenge,
      };

    case 'attempt':
      if (
        !isBoundedNonEmpty(m.attemptId, MAX_ID_LEN) ||
        !isBoundedNonEmpty(m.docId, MAX_ID_LEN) ||
        !isBoundedNonEmpty(m.origin, MAX_ORIGIN_LEN) ||
        !isBoundedNonEmpty(m.url, AUTOSAVE_MAX_URL_LEN) ||
        typeof m.actionHint !== 'string' ||
        !ACTION_HINTS.has(m.actionHint as AutoSaveActionHint) ||
        typeof m.username !== 'string' ||
        typeof m.password !== 'string' ||
        (m.newPassword !== undefined && typeof m.newPassword !== 'string') ||
        (m.isSpa !== undefined && typeof m.isSpa !== 'boolean')
      ) {
        return null;
      }
      return {
        t: 'attempt',
        attemptId: m.attemptId,
        docId: m.docId,
        origin: m.origin,
        url: m.url,
        actionHint: m.actionHint as AutoSaveActionHint,
        ...(m.isSpa !== undefined ? { isSpa: m.isSpa } : {}),
        username: m.username,
        password: m.password,
        ...(m.newPassword !== undefined ? { newPassword: m.newPassword } : {}),
      };

    case 'observe':
      if (
        !isBoundedNonEmpty(m.attemptId, MAX_ID_LEN) ||
        !isBoundedNonEmpty(m.docId, MAX_ID_LEN) ||
        !isBoundedNonEmpty(m.url, AUTOSAVE_MAX_URL_LEN) ||
        typeof m.passwordGone !== 'boolean' ||
        typeof m.hasErrorIndicator !== 'boolean' ||
        typeof m.hasOtpChallenge !== 'boolean' ||
        typeof m.urlChanged !== 'boolean' ||
        typeof m.passwordCleared !== 'boolean'
      ) {
        return null;
      }
      return {
        t: 'observe',
        attemptId: m.attemptId,
        docId: m.docId,
        url: m.url,
        passwordGone: m.passwordGone,
        hasErrorIndicator: m.hasErrorIndicator,
        hasOtpChallenge: m.hasOtpChallenge,
        urlChanged: m.urlChanged,
        passwordCleared: m.passwordCleared,
      };

    case 'pagehide':
      if (
        !isBoundedNonEmpty(m.docId, MAX_ID_LEN) ||
        !isBoundedNonEmpty(m.url, AUTOSAVE_MAX_URL_LEN)
      ) {
        return null;
      }
      return { t: 'pagehide', docId: m.docId, url: m.url };

    case 'choice':
      if (
        !isBoundedNonEmpty(m.attemptId, MAX_ID_LEN) ||
        typeof m.choice !== 'string' ||
        !CHOICES.has(m.choice as AutoSaveChoice)
      ) {
        return null;
      }
      return { t: 'choice', attemptId: m.attemptId, choice: m.choice as AutoSaveChoice };

    default:
      return null;
  }
}

export function validateAutoSaveAttempt(
  msg: Extract<AutoSaveToBgMessage, { t: 'attempt' }>,
): { ok: true } | { ok: false; reason: 'invalid_url' | 'oversized' | 'empty_password' } {
  if (msg.url.length > AUTOSAVE_MAX_URL_LEN || !stripFragment(msg.url)) {
    return { ok: false, reason: 'invalid_url' };
  }
  if (
    msg.username.length > AUTOSAVE_MAX_USERNAME_LEN ||
    msg.password.length > AUTOSAVE_MAX_PASSWORD_LEN ||
    (msg.newPassword !== undefined && msg.newPassword.length > AUTOSAVE_MAX_PASSWORD_LEN)
  ) {
    return { ok: false, reason: 'oversized' };
  }
  if (msg.actionHint === 'password-change' || msg.actionHint === 'signup') {
    if (!msg.newPassword && !msg.password) {
      return { ok: false, reason: 'empty_password' };
    }
    if (msg.actionHint === 'password-change' && !msg.newPassword) {
      return { ok: false, reason: 'empty_password' };
    }
  } else if (!msg.password) {
    return { ok: false, reason: 'empty_password' };
  }
  return { ok: true };
}

export interface AutoSaveRateLimiter {
  allow(tabId: number, docId: string): boolean;
  clearTab(tabId: number): void;
}

export function createAutoSaveRateLimiter(
  now: () => number = () => Date.now(),
): AutoSaveRateLimiter {
  const docLast = new Map<string, number>();
  const tabTimes = new Map<number, number[]>();

  return {
    allow(tabId: number, docId: string): boolean {
      const t = now();
      const docKey = `${tabId}:${docId}`;
      const lastDoc = docLast.get(docKey);
      if (lastDoc !== undefined && t - lastDoc < AUTOSAVE_DOC_COOLDOWN_MS) {
        return false;
      }
      const cutoff = t - AUTOSAVE_RATE_WINDOW_MS;
      const prev = tabTimes.get(tabId);
      const fresh = prev ? prev.filter((ts) => ts > cutoff) : [];
      if (fresh.length >= AUTOSAVE_TAB_RATE_LIMIT) {
        tabTimes.set(tabId, fresh);
        return false;
      }
      fresh.push(t);
      tabTimes.set(tabId, fresh);
      docLast.set(docKey, t);
      return true;
    },
    clearTab(tabId: number): void {
      tabTimes.delete(tabId);
      const prefix = `${tabId}:`;
      for (const k of [...docLast.keys()]) {
        if (k.startsWith(prefix)) docLast.delete(k);
      }
    },
  };
}

export type SignalEval =
  | { action: 'wait' }
  | { action: 'otp-defer'; reason: string }
  | { action: 'confirm'; reason: string }
  | { action: 'drop'; reason: string };

export function evaluateClassicHello(
  entry: AutoSavePendingEntry,
  hello: { url: string; hasVisiblePassword: boolean; hasOtpChallenge: boolean },
  nowMs: number,
): SignalEval {
  if (nowMs >= entry.expiresAt) return { action: 'drop', reason: 'ttl_expired' };
  if (hello.hasOtpChallenge || isOtpChallengeUrl(hello.url)) {
    return { action: 'otp-defer', reason: 'otp_challenge' };
  }
  if (!hello.hasVisiblePassword) {
    return {
      action: 'confirm',
      reason: entry.state === 'otp-defer' ? 'otp_success' : 'no_password_after_nav',
    };
  }
  if (isUrlChanged(entry.url, hello.url)) {
    return {
      action: 'confirm',
      reason: entry.state === 'otp-defer' ? 'otp_success' : 'classic_redirect',
    };
  }
  return { action: 'drop', reason: 'classic_password_remained' };
}

export function evaluateTabUrlChange(
  entry: AutoSavePendingEntry,
  newUrl: string,
  nowMs: number,
): SignalEval {
  if (nowMs >= entry.expiresAt) return { action: 'drop', reason: 'ttl_expired' };
  if (!isUrlChanged(entry.url, newUrl)) return { action: 'wait' };
  if (isOtpChallengeUrl(newUrl)) {
    return { action: 'otp-defer', reason: 'otp_challenge' };
  }
  return {
    action: 'confirm',
    reason: entry.state === 'otp-defer' ? 'otp_success' : 'classic_nav',
  };
}

export function evaluateObserveSignal(
  entry: AutoSavePendingEntry,
  obs: Extract<AutoSaveToBgMessage, { t: 'observe' }>,
  nowMs: number,
): SignalEval {
  if (nowMs >= entry.expiresAt) return { action: 'drop', reason: 'ttl_expired' };
  const confirmLimit = entry.isSpa ? CONFIRM_SPA_MS : CONFIRM_CLASSIC_MS;

  if (obs.hasOtpChallenge || isOtpChallengeUrl(obs.url)) {
    if (entry.state === 'otp-defer' && nowMs >= entry.createdAt + OTP_DEFER_MS) {
      return { action: 'drop', reason: 'otp_timeout' };
    }
    return { action: 'otp-defer', reason: 'otp_challenge' };
  }
  if (obs.hasErrorIndicator && !obs.urlChanged && !obs.passwordGone) {
    return { action: 'drop', reason: 'error_indicator' };
  }
  if (obs.passwordGone && obs.urlChanged) {
    return {
      action: 'confirm',
      reason: entry.state === 'otp-defer' ? 'otp_success' : 'spa_success',
    };
  }
  if (entry.state === 'otp-defer') {
    if (nowMs >= entry.createdAt + OTP_DEFER_MS) {
      return { action: 'drop', reason: 'otp_timeout' };
    }
    return { action: 'wait' };
  }
  if (nowMs >= entry.createdAt + confirmLimit) {
    return {
      action: 'drop',
      reason: obs.passwordCleared && !obs.urlChanged ? 'password_cleared_timeout' : 'confirm_timeout',
    };
  }
  return { action: 'wait' };
}

export interface AutoSaveSessionContext {
  userKey: UnwrappedUserKey;
  binding: TokenBinding;
  stamp: string;
}

export interface AutoSaveDeps {
  ext: WebExtApi;
  now?: () => number;
  /** Non-mutating unlock check used by broadcastState() so lock/sign-out never re-enter the write queue. */
  isUnlocked?(): Promise<boolean>;
  /** Returns unlocked session key, binding, and session stamp; null when locked. */
  getSession(): Promise<AutoSaveSessionContext | null>;
  isEnabled?(): Promise<boolean>;
  isNeverSave?(pageUrl: string): Promise<boolean>;
  /** Returns PSL registrable domain (or null/undefined for exact host). */
  registrableDomain?(host: string): string | null | undefined;
  /** Lists vault logins matching pageUrl for save/update targeting. */
  listTargetCandidates?(pageUrl: string): Promise<AutoSaveTargetCandidate[] | null>;
  /** Checks whether a popup draft already exists for NEW_LOGIN. */
  hasNewLoginDraft?(): Promise<boolean>;
  /** Returns true when an existing saved login's password equals submittedPassword (suppresses unchanged prompts). */
  matchesItemPassword?(itemId: string, submittedPassword: string): Promise<boolean>;
  saveCreate?(changes: LoginChanges): Promise<SaveResult>;
  saveUpdate?(itemId: string, baseRevision: string, changes: LoginChanges): Promise<SaveResult>;
  /** Internal hook for decisions (tests / observers). */
  onDecision?(decision: AutoSaveDecision): void;
}

interface PortSession {
  port: ExtPort;
  tabId: number;
  origin: string;
  docId: string | null;
}

type PersistedAutoSaveTarget =
  | { kind: 'save' }
  | { kind: 'update'; itemId: string; baseRevision: string; hasExistingUsername: boolean };

interface PersistedPromptEntry {
  attemptId: string;
  tabId: number;
  docId: string | null;
  origin: string;
  host: string;
  siteKey: string;
  actionHint: AutoSaveActionHint;
  target: PersistedAutoSaveTarget;
  folderName?: string;
  delivered: boolean;
}

interface PromptEntry extends PersistedPromptEntry {
  credDigest?: string;
}

interface PendingEditPointer {
  attemptId: string;
  tabId: number;
  origin: string;
  host: string;
  actionHint: AutoSaveActionHint;
  target: PersistedAutoSaveTarget;
  expiresAt: number;
}

interface PersistedHandoffState {
  prompted?: Record<string, PersistedPromptEntry>;
  pendingEdit?: PendingEditPointer | null;
}

function normalizePersistedTarget(raw: unknown): PersistedAutoSaveTarget | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const t = raw as Record<string, unknown>;
  if (t.kind === 'save') return { kind: 'save' };
  if (
    t.kind === 'update' &&
    isBoundedNonEmpty(t.itemId, MAX_ID_LEN) &&
    isBoundedNonEmpty(t.baseRevision, MAX_ID_LEN) &&
    typeof t.hasExistingUsername === 'boolean'
  ) {
    return {
      kind: 'update',
      itemId: t.itemId,
      baseRevision: t.baseRevision,
      hasExistingUsername: t.hasExistingUsername,
    };
  }
  return null;
}

function normalizePersistedPrompt(raw: unknown): PersistedPromptEntry | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const p = raw as Record<string, unknown>;
  const target = normalizePersistedTarget(p.target);
  if (
    !target ||
    !isBoundedNonEmpty(p.attemptId, MAX_ID_LEN) ||
    typeof p.tabId !== 'number' ||
    !Number.isInteger(p.tabId) ||
    p.tabId < 0 ||
    (p.docId !== null && !isBoundedNonEmpty(p.docId, MAX_ID_LEN)) ||
    !isBoundedNonEmpty(p.origin, MAX_ORIGIN_LEN) ||
    !isBoundedNonEmpty(p.host, MAX_SITE_KEY_LEN) ||
    !isBoundedNonEmpty(p.siteKey, MAX_SITE_KEY_LEN) ||
    typeof p.actionHint !== 'string' ||
    !ACTION_HINTS.has(p.actionHint as AutoSaveActionHint) ||
    (p.folderName !== undefined && typeof p.folderName !== 'string') ||
    typeof p.delivered !== 'boolean'
  ) {
    return null;
  }
  return {
    attemptId: p.attemptId,
    tabId: p.tabId,
    docId: p.docId,
    origin: p.origin,
    host: p.host,
    siteKey: p.siteKey,
    actionHint: p.actionHint as AutoSaveActionHint,
    target,
    ...(p.folderName ? { folderName: p.folderName } : {}),
    delivered: p.delivered,
  };
}

function normalizePendingEdit(raw: unknown): PendingEditPointer | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const pe = raw as Record<string, unknown>;
  const target = normalizePersistedTarget(pe.target);
  if (
    !target ||
    !isBoundedNonEmpty(pe.attemptId, MAX_ID_LEN) ||
    typeof pe.tabId !== 'number' ||
    !Number.isInteger(pe.tabId) ||
    pe.tabId < 0 ||
    !isBoundedNonEmpty(pe.origin, MAX_ORIGIN_LEN) ||
    !isBoundedNonEmpty(pe.host, MAX_SITE_KEY_LEN) ||
    typeof pe.actionHint !== 'string' ||
    !ACTION_HINTS.has(pe.actionHint as AutoSaveActionHint) ||
    typeof pe.expiresAt !== 'number' ||
    !Number.isFinite(pe.expiresAt)
  ) {
    return null;
  }
  return {
    attemptId: pe.attemptId,
    tabId: pe.tabId,
    origin: pe.origin,
    host: pe.host,
    actionHint: pe.actionHint as AutoSaveActionHint,
    target,
    expiresAt: pe.expiresAt,
  };
}

function toPersistedPrompt(p: PromptEntry): PersistedPromptEntry {
  return {
    attemptId: p.attemptId,
    tabId: p.tabId,
    docId: p.docId,
    origin: p.origin,
    host: p.host,
    siteKey: p.siteKey,
    actionHint: p.actionHint,
    target: p.target,
    ...(p.folderName ? { folderName: p.folderName } : {}),
    delivered: p.delivered,
  };
}

export function createAutoSaveHandler(deps: AutoSaveDeps) {
  const { ext } = deps;
  const nowFn = deps.now ?? (() => Date.now());
  const limiter = createAutoSaveRateLimiter(nowFn);
  const sessions = new Map<ExtPort, PortSession>();
  const lastFills = new Map<number, { origin: string; digest: string }>();
  const prompted = new Map<string, PromptEntry>();
  let pendingEdit: PendingEditPointer | null = null;
  let hydrated = false;
  let pendingQueue: Promise<void> = Promise.resolve();
  // Bumped synchronously by wipeAll() / wipeTab() so in-flight writes started before lock or tab close fail closed.
  let wipeEpoch = 0;
  const tabWipeEpochs = new Map<number, number>();
  const regDomain = deps.registrableDomain ?? (() => null);

  function withPendingMapLock<T>(fn: () => Promise<T>): Promise<T> {
    const next = pendingQueue.then(fn, fn);
    pendingQueue = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  function promptMsgFor(p: PromptEntry): BgToAutoSaveMessage {
    return {
      t: 'prompt',
      attemptId: p.attemptId,
      kind: p.target.kind,
      host: p.host,
      ...(p.folderName ? { folderName: p.folderName } : {}),
    };
  }

  async function openTrustedPopup(): Promise<void> {
    try {
      if (typeof ext.action?.openPopup === 'function') {
        await ext.action.openPopup();
        return;
      }
    } catch {
      // Fallback to opening popup.html in a tab when openPopup is unsupported or blocked.
    }
    try {
      if (ext.tabs?.create) {
        await ext.tabs.create({ url: ext.runtime.getURL('popup.html') });
      }
    } catch {
      // Best effort.
    }
  }

  async function readNeverList(): Promise<string[]> {
    try {
      const raw = await ext.storage.local.get(LOCAL_SAVE_NEVER);
      return normalizeSaveNeverList(raw[LOCAL_SAVE_NEVER]);
    } catch {
      return [];
    }
  }

  async function checkNeverSave(pageUrl: string): Promise<boolean> {
    if (deps.isNeverSave) return deps.isNeverSave(pageUrl).catch(() => false);
    const parsed = parsePageUrl(pageUrl);
    if (!parsed) return true;
    const siteKey = inlineSiteKeyFromUrl(pageUrl, regDomain);
    const list = await readNeverList();
    return isSitePaused(siteKey, parsed.host, list);
  }

  async function recordFill(info: {
    tabId: number;
    url: string;
    username: string;
    password: string | null;
  }): Promise<void> {
    const clean = stripFragment(info.url);
    const origin = clean ? originOfUrl(clean) : null;
    if (!origin) return;
    try {
      const digest = await hashFillCredentials(origin, info.username, info.password ?? '');
      lastFills.set(info.tabId, { origin, digest });
    } catch {
      // Best effort: never block fill on digest failure.
    }
  }

  function clearPromptedForTab(tabId: number): boolean {
    let removed = false;
    for (const [id, p] of prompted) {
      if (p.tabId === tabId) {
        prompted.delete(id);
        removed = true;
      }
    }
    return removed;
  }

  const post = (port: ExtPort, msg: BgToAutoSaveMessage): void => {
    try {
      port.postMessage(msg);
    } catch {
      sessions.delete(port);
    }
  };

  const postToTab = (tabId: number, msg: BgToAutoSaveMessage): void => {
    for (const [port, s] of [...sessions]) {
      if (s.tabId === tabId) post(port, msg);
    }
  };

  async function readEnabled(): Promise<boolean> {
    if (deps.isEnabled) return deps.isEnabled().catch(() => false);
    try {
      const raw = await ext.storage.local.get(LOCAL_INLINE_SETTINGS);
      return normalizeInlineSettings(raw[LOCAL_INLINE_SETTINGS]).enabled;
    } catch {
      return false;
    }
  }

  async function readPendingMap(): Promise<Record<string, AutoSavePendingEntry>> {
    try {
      const raw = await ext.storage.session.get(SESSION_AUTOSAVE_PENDING);
      const val = raw[SESSION_AUTOSAVE_PENDING];
      if (!val || typeof val !== 'object' || Array.isArray(val)) return {};
      return val as Record<string, AutoSavePendingEntry>;
    } catch {
      return {};
    }
  }

  async function readRawHandoff(): Promise<{
    prompted: Record<string, PersistedPromptEntry>;
    pendingEdit: PendingEditPointer | null;
    invalid: boolean;
  }> {
    try {
      const raw = await ext.storage.session.get(SESSION_AUTOSAVE_HANDOFF);
      const val = raw[SESSION_AUTOSAVE_HANDOFF];
      if (val === undefined) return { prompted: {}, pendingEdit: null, invalid: false };
      if (!val || typeof val !== 'object' || Array.isArray(val)) {
        return { prompted: {}, pendingEdit: null, invalid: true };
      }
      const obj = val as PersistedHandoffState;
      const outPrompted: Record<string, PersistedPromptEntry> = {};
      let invalid = false;
      if (obj.prompted !== undefined) {
        if (!obj.prompted || typeof obj.prompted !== 'object' || Array.isArray(obj.prompted)) {
          invalid = true;
        } else {
          for (const [id, entry] of Object.entries(obj.prompted)) {
            const norm = normalizePersistedPrompt(entry);
            if (norm && norm.attemptId === id) outPrompted[id] = norm;
            else invalid = true;
          }
        }
      }
      let outEdit: PendingEditPointer | null = null;
      if (obj.pendingEdit !== undefined && obj.pendingEdit !== null) {
        const norm = normalizePendingEdit(obj.pendingEdit);
        if (norm) outEdit = norm;
        else invalid = true;
      }
      return { prompted: outPrompted, pendingEdit: outEdit, invalid };
    } catch {
      return { prompted: {}, pendingEdit: null, invalid: false };
    }
  }

  async function hydrateHandoffLocked(
    pendingMap: Record<string, AutoSavePendingEntry>,
    opts?: { keepExpiredEdit?: boolean },
  ): Promise<boolean> {
    if (hydrated) return false;
    const epoch = wipeEpoch;
    const raw = await readRawHandoff();
    if (epoch !== wipeEpoch) return false;
    hydrated = true;
    const now = nowFn();
    let dirty = raw.invalid;
    for (const [id, entry] of Object.entries(raw.prompted)) {
      const pending = pendingMap[id];
      if (pending && now < pending.expiresAt) {
        prompted.set(id, entry);
      } else {
        dirty = true;
      }
    }
    if (raw.pendingEdit) {
      const pe = raw.pendingEdit;
      const pending = pendingMap[pe.attemptId];
      if (!pending) {
        dirty = true;
      } else if (!opts?.keepExpiredEdit && (now >= pe.expiresAt || now >= pending.expiresAt)) {
        dirty = true;
      } else {
        pendingEdit = pe;
      }
    }
    return dirty;
  }

  async function writeHandoffLocked(): Promise<boolean> {
    try {
      const promptedObj: Record<string, PersistedPromptEntry> = {};
      for (const [id, p] of prompted) {
        promptedObj[id] = toPersistedPrompt(p);
      }
      if (Object.keys(promptedObj).length === 0 && !pendingEdit) {
        await ext.storage.session.remove(SESSION_AUTOSAVE_HANDOFF);
      } else {
        const payload: PersistedHandoffState = {};
        if (Object.keys(promptedObj).length > 0) payload.prompted = promptedObj;
        if (pendingEdit) payload.pendingEdit = pendingEdit;
        await ext.storage.session.set({ [SESSION_AUTOSAVE_HANDOFF]: payload });
      }
      return true;
    } catch {
      return false;
    }
  }

  async function scheduleSweepAlarm(map: Record<string, AutoSavePendingEntry>): Promise<void> {
    const entries = Object.values(map);
    if (entries.length === 0) {
      await ext.alarms.clear(ALARM_AUTOSAVE_SWEEP).catch(() => {});
      return;
    }
    let soonest = Infinity;
    for (const e of entries) {
      if (e.expiresAt < soonest) soonest = e.expiresAt;
    }
    if (Number.isFinite(soonest)) {
      await ext.alarms.create(ALARM_AUTOSAVE_SWEEP, { when: Math.max(nowFn() + 1000, soonest) });
    }
  }

  async function writePendingMap(map: Record<string, AutoSavePendingEntry>): Promise<boolean> {
    try {
      if (Object.keys(map).length === 0) {
        await ext.storage.session.remove(SESSION_AUTOSAVE_PENDING);
      } else {
        await ext.storage.session.set({ [SESSION_AUTOSAVE_PENDING]: map });
      }
      await scheduleSweepAlarm(map);
      return true;
    } catch {
      return false;
    }
  }

  async function sweepExpired(): Promise<number> {
    const epoch = wipeEpoch;
    const drops = await withPendingMapLock(async () => {
      if (epoch !== wipeEpoch) return [] as Array<{ id: string; entry: AutoSavePendingEntry }>;
      const map = await readPendingMap();
      if (epoch !== wipeEpoch) return [] as Array<{ id: string; entry: AutoSavePendingEntry }>;
      let handoffDirty = await hydrateHandoffLocked(map);
      if (epoch !== wipeEpoch) return [] as Array<{ id: string; entry: AutoSavePendingEntry }>;
      const keys = Object.keys(map);
      if (keys.length === 0) {
        for (const id of [...prompted.keys()]) {
          prompted.delete(id);
          handoffDirty = true;
        }
        if (pendingEdit) {
          pendingEdit = null;
          handoffDirty = true;
        }
        if (handoffDirty) await writeHandoffLocked();
        if (epoch !== wipeEpoch) return [] as Array<{ id: string; entry: AutoSavePendingEntry }>;
        await ext.alarms.clear(ALARM_AUTOSAVE_SWEEP).catch(() => {});
        return [] as Array<{ id: string; entry: AutoSavePendingEntry }>;
      }
      const now = nowFn();
      const next: Record<string, AutoSavePendingEntry> = {};
      const expired: Array<{ id: string; entry: AutoSavePendingEntry }> = [];
      for (const k of keys) {
        const entry = map[k]!;
        if (now >= entry.expiresAt) {
          if (prompted.delete(k)) handoffDirty = true;
          if (pendingEdit?.attemptId === k) {
            pendingEdit = null;
            handoffDirty = true;
          }
          expired.push({ id: k, entry });
        } else {
          next[k] = entry;
        }
      }
      for (const id of [...prompted.keys()]) {
        if (!(id in next)) {
          prompted.delete(id);
          handoffDirty = true;
        }
      }
      if (pendingEdit && (!(pendingEdit.attemptId in next) || now >= pendingEdit.expiresAt)) {
        pendingEdit = null;
        handoffDirty = true;
      }
      if (epoch !== wipeEpoch) return [] as Array<{ id: string; entry: AutoSavePendingEntry }>;
      if (expired.length > 0) {
        await writePendingMap(next);
      } else {
        await scheduleSweepAlarm(next);
      }
      if (epoch !== wipeEpoch) return [] as Array<{ id: string; entry: AutoSavePendingEntry }>;
      if (handoffDirty) await writeHandoffLocked();
      return expired;
    });
    if (epoch !== wipeEpoch) return 0;
    for (const { id, entry } of drops) {
      emitDecision(id, entry, 'drop', 'ttl_expired');
    }
    return drops.length;
  }

  function emitDecision(
    attemptId: string,
    entry: AutoSavePendingEntry,
    outcome: 'confirm' | 'drop',
    reason: string,
  ): void {
    postToTab(entry.tabId, { t: 'decision', attemptId, outcome, reason });
    deps.onDecision?.({
      attemptId,
      tabId: entry.tabId,
      docId: entry.docId,
      origin: entry.origin,
      url: entry.url,
      actionHint: entry.actionHint,
      outcome,
      reason,
    });
  }

  async function wipeAll(onlyIfPresent = false): Promise<void> {
    wipeEpoch++;
    tabWipeEpochs.clear();
    prompted.clear();
    lastFills.clear();
    pendingEdit = null;
    hydrated = true;
    await withPendingMapLock(async () => {
      prompted.clear();
      pendingEdit = null;
      if (onlyIfPresent) {
        const raw = await ext.storage.session
          .get([SESSION_AUTOSAVE_PENDING, SESSION_AUTOSAVE_HANDOFF])
          .catch(() => ({} as Record<string, unknown>));
        const pendingVal = raw[SESSION_AUTOSAVE_PENDING];
        const hasPending =
          pendingVal &&
          typeof pendingVal === 'object' &&
          !Array.isArray(pendingVal) &&
          Object.keys(pendingVal as Record<string, unknown>).length > 0;
        const hasHandoff = raw[SESSION_AUTOSAVE_HANDOFF] !== undefined;
        if (!hasPending && !hasHandoff) return;
      }
      await ext.storage.session
        .remove([SESSION_AUTOSAVE_PENDING, SESSION_AUTOSAVE_HANDOFF])
        .catch(() => {});
      await ext.alarms.clear(ALARM_AUTOSAVE_SWEEP).catch(() => {});
    });
  }

  async function wipeTab(tabId: number): Promise<void> {
    const epoch = wipeEpoch;
    tabWipeEpochs.set(tabId, (tabWipeEpochs.get(tabId) ?? 0) + 1);
    limiter.clearTab(tabId);
    lastFills.delete(tabId);
    let inMemDirty = clearPromptedForTab(tabId);
    if (pendingEdit?.tabId === tabId) {
      pendingEdit = null;
      inMemDirty = true;
    }
    await withPendingMapLock(async () => {
      if (epoch !== wipeEpoch) return;
      const map = await readPendingMap();
      let handoffDirty = (await hydrateHandoffLocked(map)) || inMemDirty;
      if (clearPromptedForTab(tabId)) handoffDirty = true;
      if (pendingEdit?.tabId === tabId) {
        pendingEdit = null;
        handoffDirty = true;
      }
      let changed = false;
      const next: Record<string, AutoSavePendingEntry> = {};
      for (const [id, entry] of Object.entries(map)) {
        if (entry.tabId === tabId) {
          changed = true;
          if (prompted.delete(id)) handoffDirty = true;
          if (pendingEdit?.attemptId === id) {
            pendingEdit = null;
            handoffDirty = true;
          }
        } else {
          next[id] = entry;
        }
      }
      if (changed) await writePendingMap(next);
      if (handoffDirty) await writeHandoffLocked();
    });
  }

  async function deletePendingEntry(attemptId: string): Promise<void> {
    const epoch = wipeEpoch;
    let inMemDirty = prompted.delete(attemptId);
    if (pendingEdit?.attemptId === attemptId) {
      pendingEdit = null;
      inMemDirty = true;
    }
    await withPendingMapLock(async () => {
      if (epoch !== wipeEpoch) return;
      const map = await readPendingMap();
      let handoffDirty = (await hydrateHandoffLocked(map)) || inMemDirty;
      if (prompted.delete(attemptId)) handoffDirty = true;
      if (pendingEdit?.attemptId === attemptId) {
        pendingEdit = null;
        handoffDirty = true;
      }
      if (attemptId in map) {
        delete map[attemptId];
        await writePendingMap(map);
      }
      if (handoffDirty) await writeHandoffLocked();
    });
  }

  async function prepareAndPrompt(
    attemptId: string,
    entry: AutoSavePendingEntry,
    epoch = wipeEpoch,
    tabEpoch = tabWipeEpochs.get(entry.tabId) ?? 0,
  ): Promise<void> {
    const isStale = () => epoch !== wipeEpoch || tabEpoch !== (tabWipeEpochs.get(entry.tabId) ?? 0);
    if (isStale()) return;

    // Emit non-secret internal decision first.
    emitDecision(attemptId, entry, 'confirm', 'ready');

    if (!deps.listTargetCandidates || !deps.saveCreate || !deps.saveUpdate) {
      // No save wiring provided (e.g. PR 3 dark unit tests): drop entry immediately.
      await deletePendingEntry(attemptId);
      return;
    }

    const [enabled, neverSave, session] = await Promise.all([
      readEnabled(),
      checkNeverSave(entry.url),
      deps.getSession().catch(() => null),
    ]);
    if (isStale()) return;
    if (!enabled || neverSave || !session || session.stamp !== entry.stamp) {
      await deletePendingEntry(attemptId);
      return;
    }

    const candidate = await openCandidate(attemptId);
    if (isStale()) return;
    if (!candidate) {
      await deletePendingEntry(attemptId);
      return;
    }

    const submittedPassword = candidate.newPassword ?? candidate.password;
    if (!submittedPassword) {
      await deletePendingEntry(attemptId);
      return;
    }

    let credDigest: string | undefined;
    try {
      credDigest = await hashFillCredentials(entry.origin, candidate.username, submittedPassword);
    } catch {
      // Proceed if hashing fails unexpectedly.
    }

    // Suppress prompt when submitted credentials equal the last notchkey fill digest.
    const lastFill = lastFills.get(entry.tabId);
    if (credDigest && lastFill && lastFill.origin === entry.origin && credDigest === lastFill.digest) {
      await deletePendingEntry(attemptId);
      return;
    }

    // Suppress duplicate prompt already active on this tab/origin for the same credentials.
    if (credDigest) {
      for (const existing of prompted.values()) {
        if (
          existing.tabId === entry.tabId &&
          existing.origin === entry.origin &&
          existing.credDigest === credDigest
        ) {
          await deletePendingEntry(attemptId);
          return;
        }
      }
    }

    const candidates = await deps.listTargetCandidates(entry.url).catch(() => null);
    if (isStale()) return;
    if (!candidates) {
      await deletePendingEntry(attemptId);
      return;
    }
    const target = chooseAutoSaveTarget(entry.actionHint, candidate.username, candidates);
    if (target.kind === 'skip') {
      await deletePendingEntry(attemptId);
      return;
    }

    // B1/B11: suppress unchanged prompt when submitted password matches the existing saved login.
    if (target.kind === 'update' && deps.matchesItemPassword) {
      const unchanged = await deps.matchesItemPassword(target.itemId, submittedPassword).catch(() => false);
      if (isStale()) return;
      if (unchanged) {
        await deletePendingEntry(attemptId);
        return;
      }
    }

    // Suppress duplicate update prompt already active for the same item on this tab.
    if (target.kind === 'update') {
      for (const existing of prompted.values()) {
        if (
          existing.tabId === entry.tabId &&
          existing.origin === entry.origin &&
          existing.target.kind === 'update' &&
          existing.target.itemId === target.itemId
        ) {
          await deletePendingEntry(attemptId);
          return;
        }
      }
    }

    if (target.kind === 'save' && deps.hasNewLoginDraft) {
      const hasDraft = await deps.hasNewLoginDraft().catch(() => false);
      if (isStale()) return;
      if (hasDraft) {
        await deletePendingEntry(attemptId);
        return;
      }
    }

    if (isStale()) return;

    let host = '';
    try {
      host = new URL(entry.origin).hostname;
    } catch {
      await deletePendingEntry(attemptId);
      return;
    }
    const siteKey = inlineSiteKeyFromUrl(entry.origin, regDomain) ?? host.toLowerCase();
    const matchedFolder =
      target.kind === 'update'
        ? candidates.find((c) => c.id === target.itemId)?.folderName?.trim() || undefined
        : undefined;

    const persistedTarget: PersistedAutoSaveTarget =
      target.kind === 'save'
        ? { kind: 'save' }
        : {
            kind: 'update',
            itemId: target.itemId,
            baseRevision: target.baseRevision,
            hasExistingUsername: Boolean(target.existingUsername),
          };

    const pEntry: PromptEntry = {
      attemptId,
      tabId: entry.tabId,
      docId: null,
      origin: entry.origin,
      host,
      siteKey,
      actionHint: entry.actionHint,
      target: persistedTarget,
      ...(matchedFolder ? { folderName: matchedFolder } : {}),
      ...(credDigest ? { credDigest } : {}),
      delivered: false,
    };

    let deliveredPort: ExtPort | null = null;
    const committed = await withPendingMapLock(async () => {
      if (isStale()) return false;
      const map = await readPendingMap();
      const cur = map[attemptId];
      if (!cur || nowFn() >= cur.expiresAt) return false;
      await hydrateHandoffLocked(map);
      // Deliver immediately if a matching live port is already open on this tab.
      for (const [port, s] of sessions) {
        if (s.tabId === entry.tabId && s.docId && s.origin === entry.origin) {
          pEntry.docId = s.docId;
          pEntry.delivered = true;
          deliveredPort = port;
          break;
        }
      }
      // Classic navigation in flight: hold until the destination document sends hello.
      prompted.set(attemptId, pEntry);
      const ok = await writeHandoffLocked();
      if (!ok) {
        prompted.delete(attemptId);
        return false;
      }
      return true;
    });
    if (!committed || isStale()) return;
    if (deliveredPort) {
      post(deliveredPort, promptMsgFor(pEntry));
    }
  }

  async function applyPendingEvaluations(
    evaluate: (attemptId: string, entry: AutoSavePendingEntry, now: number) => SignalEval | null,
  ): Promise<void> {
    const epoch = wipeEpoch;
    const hasSaveWiring = Boolean(deps.listTargetCandidates && deps.saveCreate && deps.saveUpdate);
    type PendingEffect =
      | { kind: 'otp-defer'; attemptId: string; entry: AutoSavePendingEntry; reason: string }
      | { kind: 'prompt'; attemptId: string; entry: AutoSavePendingEntry; tabEpoch: number }
      | { kind: 'decision'; attemptId: string; entry: AutoSavePendingEntry; outcome: 'confirm' | 'drop'; reason: string };
    const effects: PendingEffect[] = [];

    await withPendingMapLock(async () => {
      if (epoch !== wipeEpoch) return;
      const map = await readPendingMap();
      let handoffDirty = await hydrateHandoffLocked(map);
      const now = nowFn();
      let changed = false;
      for (const [attemptId, entry] of Object.entries(map)) {
        if (prompted.has(attemptId)) continue;
        const ev = evaluate(attemptId, entry, now);
        if (!ev || ev.action === 'wait') continue;
        if (ev.action === 'otp-defer') {
          if (entry.state !== 'otp-defer') {
            map[attemptId] = { ...entry, state: 'otp-defer' };
            changed = true;
          }
          effects.push({ kind: 'otp-defer', attemptId, entry, reason: ev.reason });
        } else if (ev.action === 'confirm' && hasSaveWiring) {
          effects.push({ kind: 'prompt', attemptId, entry, tabEpoch: tabWipeEpochs.get(entry.tabId) ?? 0 });
        } else {
          delete map[attemptId];
          if (prompted.delete(attemptId)) handoffDirty = true;
          if (pendingEdit?.attemptId === attemptId) {
            pendingEdit = null;
            handoffDirty = true;
          }
          changed = true;
          effects.push({ kind: 'decision', attemptId, entry, outcome: ev.action, reason: ev.reason });
        }
      }
      if (changed) await writePendingMap(map);
      if (handoffDirty) await writeHandoffLocked();
    });

    for (const eff of effects) {
      if (eff.kind === 'otp-defer') {
        postToTab(eff.entry.tabId, { t: 'decision', attemptId: eff.attemptId, outcome: 'otp-defer', reason: eff.reason });
      } else if (eff.kind === 'prompt') {
        if (epoch !== wipeEpoch || eff.tabEpoch !== (tabWipeEpochs.get(eff.entry.tabId) ?? 0)) continue;
        await prepareAndPrompt(eff.attemptId, eff.entry, epoch, eff.tabEpoch);
      } else {
        emitDecision(eff.attemptId, eff.entry, eff.outcome, eff.reason);
      }
    }
  }

  /** Decrypts a pending encrypted candidate only when unlocked with matching session stamp & binding. */
  async function openCandidate(attemptId: string): Promise<AutoSaveCandidate | null> {
    const epoch = wipeEpoch;
    await sweepExpired();
    const loaded = await withPendingMapLock(async () => {
      if (epoch !== wipeEpoch) return null;
      const map = await readPendingMap();
      const found = map[attemptId];
      if (!found) return null;
      if (nowFn() >= found.expiresAt) {
        delete map[attemptId];
        await writePendingMap(map);
        return null;
      }
      return { entry: found, tabEpoch: tabWipeEpochs.get(found.tabId) ?? 0 };
    });
    if (!loaded) return null;
    const { entry, tabEpoch } = loaded;
    const isStale = () => epoch !== wipeEpoch || tabEpoch !== (tabWipeEpochs.get(entry.tabId) ?? 0);
    const session = await deps.getSession().catch(() => null);
    if (isStale()) return null;
    if (!session || session.stamp !== entry.stamp) {
      await deletePendingEntry(attemptId);
      return null;
    }
    try {
      const plain = await openForDevice(
        autoSavePurpose(attemptId),
        entry.box,
        session.userKey,
        session.binding,
      );
      if (isStale()) return null;
      const parsed = JSON.parse(plain) as Partial<AutoSaveCandidate>;
      if (typeof parsed.username !== 'string' || typeof parsed.password !== 'string') {
        await deletePendingEntry(attemptId);
        return null;
      }
      return {
        username: parsed.username,
        password: parsed.password,
        ...(typeof parsed.newPassword === 'string' ? { newPassword: parsed.newPassword } : {}),
      };
    } catch {
      if (!isStale()) await deletePendingEntry(attemptId);
      return null;
    }
  }

  async function syncScriptRegistration(enabled: boolean): Promise<boolean> {
    const scripting = ext.scripting;
    if (!scripting?.registerContentScripts || !scripting?.unregisterContentScripts) {
      return true;
    }
    try {
      if (enabled) {
        const existing = await scripting.getRegisteredContentScripts?.({ ids: [AUTOSAVE_SCRIPT_ID] });
        if (!existing || !existing.some((s) => s.id === AUTOSAVE_SCRIPT_ID)) {
          await scripting.registerContentScripts([
            {
              id: AUTOSAVE_SCRIPT_ID,
              matches: [...AUTOSAVE_MATCHES],
              js: [AUTOSAVE_SCRIPT_FILE],
              runAt: 'document_idle',
              allFrames: false,
              world: 'ISOLATED',
              persistAcrossSessions: true,
            },
          ]);
          const neverList = deps.isNeverSave ? null : await readNeverList();
          await injectScriptIntoOpenTabs(ext, AUTOSAVE_SCRIPT_FILE, (url) => {
            if (deps.isNeverSave) return deps.isNeverSave(url).catch(() => false);
            const parsed = parsePageUrl(url);
            if (!parsed) return true;
            const siteKey = inlineSiteKeyFromUrl(url, regDomain);
            return isSitePaused(siteKey, parsed.host, neverList ?? []);
          });
        }
      } else {
        const existing = await scripting
          .getRegisteredContentScripts?.({ ids: [AUTOSAVE_SCRIPT_ID] })
          .catch(() => undefined);
        if (!scripting.getRegisteredContentScripts || !existing || existing.some((s) => s.id === AUTOSAVE_SCRIPT_ID)) {
          await scripting.unregisterContentScripts({ ids: [AUTOSAVE_SCRIPT_ID] }).catch(() => {});
        }
      }
      return true;
    } catch {
      return false;
    }
  }

  async function reconcileScriptRegistration(): Promise<boolean> {
    return syncScriptRegistration(await readEnabled());
  }

  async function broadcastState(): Promise<void> {
    const [enabled, unlocked] = await Promise.all([
      readEnabled(),
      deps.isUnlocked
        ? deps.isUnlocked().catch(() => false)
        : deps.getSession().then((s) => s !== null).catch(() => false),
    ]);
    const locked = !unlocked;
    if (!enabled || locked) {
      await wipeAll(true);
    }
    if (sessions.size === 0) return;
    for (const [port, s] of [...sessions]) {
      const neverSave = await checkNeverSave(s.origin);
      post(port, { t: 'state', enabled, neverSave, locked });
      if (!enabled) {
        post(port, { t: 'close' });
      }
    }
  }

  async function handleTabUpdated(tabId: number, changeInfo: TabChangeInfo, _tab: TabInfo): Promise<void> {
    const url = changeInfo.url;
    if (!url) return;
    await sweepExpired();
    await applyPendingEvaluations((_id, entry, now) => {
      if (entry.tabId !== tabId || (entry.state !== 'confirming' && entry.state !== 'otp-defer')) {
        return null;
      }
      return evaluateTabUrlChange(entry, url, now);
    });
  }

  async function handleTabRemoved(tabId: number): Promise<void> {
    await wipeTab(tabId);
    for (const [port, s] of [...sessions]) {
      if (s.tabId === tabId) {
        sessions.delete(port);
        try {
          port.disconnect();
        } catch {}
      }
    }
  }

  ext.tabs?.onUpdated?.addListener((tabId, info, tab) => {
    void handleTabUpdated(tabId, info, tab);
  });
  ext.tabs?.onRemoved?.addListener((tabId) => {
    void handleTabRemoved(tabId);
  });
  ext.permissions?.onRemoved?.addListener((perms) => {
    const origins = perms?.origins;
    if (!Array.isArray(origins)) return;
    if (origins.some((o) => (AUTOSAVE_MATCHES as readonly string[]).includes(o))) {
      void (async () => {
        await wipeAll();
        await syncScriptRegistration(false);
        for (const [port] of [...sessions]) {
          post(port, { t: 'state', enabled: false, neverSave: false, locked: true });
          post(port, { t: 'close' });
          sessions.delete(port);
          try {
            port.disconnect();
          } catch {}
        }
      })();
    }
  });

  async function verifyTabUrl(port: ExtPort, tabId: number): Promise<string | null> {
    if (!ext.tabs?.get) return null;
    let tabUrl: string | undefined;
    try {
      const tab = await ext.tabs.get(tabId);
      tabUrl = tab?.url;
    } catch {
      return null;
    }
    if (!isAllowedContentSender(port.sender, ext.runtime.id, tabUrl)) {
      return null;
    }
    return stripFragment(tabUrl ?? '');
  }

  function handleAutoSavePort(port: ExtPort): void {
    if (port.name !== AUTOSAVE_PORT) {
      port.disconnect();
      return;
    }
    const tabId = port.sender?.tab?.id;
    if (typeof tabId !== 'number' || !Number.isInteger(tabId) || tabId < 0) {
      port.disconnect();
      return;
    }

    let session: PortSession | null = null;
    let closed = false;
    let chain = Promise.resolve();

    const closePort = () => {
      if (closed) return;
      closed = true;
      sessions.delete(port);
      try {
        port.disconnect();
      } catch {}
    };

    port.onDisconnect.addListener(() => {
      const g = globalThis as { chrome?: { runtime?: { lastError?: unknown } }; browser?: { runtime?: { lastError?: unknown } } };
      void g.chrome?.runtime?.lastError;
      void g.browser?.runtime?.lastError;
      closed = true;
      sessions.delete(port);
    });

    const ready = (async () => {
      const cleanUrl = await verifyTabUrl(port, tabId);
      if (!cleanUrl || closed) {
        closePort();
        return;
      }
      const origin = originOfUrl(cleanUrl);
      if (!origin || !parsePageUrl(cleanUrl)) {
        closePort();
        return;
      }
      session = { port, tabId, origin, docId: null };
      sessions.set(port, session);
    })();

    port.onMessage.addListener((raw) => {
      chain = chain
        .then(async () => {
          await ready;
          if (closed || !session) return;

          const msg = parseAutoSaveMessage(raw);
          if (!msg) {
            closePort();
            return;
          }

          await sweepExpired();

          const freshUrl = await verifyTabUrl(port, session.tabId);
          const freshOrigin = freshUrl ? originOfUrl(freshUrl) : null;
          if (!freshUrl || !freshOrigin || freshOrigin !== session.origin || closed) {
            post(port, { t: 'close' });
            closePort();
            return;
          }

          if (msg.t === 'hello') {
            if (msg.origin !== session.origin) {
              post(port, { t: 'close' });
              closePort();
              return;
            }
            session.docId = msg.docId;

            // Classic navigation completion check for any pending entry on this tab from a prior doc.
            const helloTabId = session.tabId;
            const helloDocId = msg.docId;
            await applyPendingEvaluations((_id, entry, now) => {
              if (entry.tabId !== helloTabId || entry.docId === helloDocId) return null;
              return evaluateClassicHello(entry, msg, now);
            });

            const [enabled, auth, neverSave] = await Promise.all([
              readEnabled(),
              deps.getSession().catch(() => null),
              checkNeverSave(freshUrl),
            ]);
            post(port, { t: 'state', enabled, neverSave, locked: !auth });

            // Deliver any confirmed classic-navigation prompt waiting for this tab's new document.
            if (enabled && auth && !neverSave) {
              const docSiteKey = inlineSiteKeyFromUrl(freshUrl, regDomain) ?? '';
              const helloEpoch = wipeEpoch;
              const helloTabEpoch = tabWipeEpochs.get(session.tabId) ?? 0;
              const helloOrigin = session.origin;
              const toDeliver = await withPendingMapLock(async () => {
                if (
                  helloEpoch !== wipeEpoch ||
                  helloTabEpoch !== (tabWipeEpochs.get(helloTabId) ?? 0)
                ) {
                  return [] as BgToAutoSaveMessage[];
                }
                const map = await readPendingMap();
                let handoffDirty = await hydrateHandoffLocked(map);
                const msgs: BgToAutoSaveMessage[] = [];
                const updated: Array<{ p: PromptEntry; prevDocId: string | null; prevOrigin: string }> = [];
                for (const p of prompted.values()) {
                  if (
                    !p.delivered &&
                    p.tabId === helloTabId &&
                    (p.origin === helloOrigin || (docSiteKey && docSiteKey === p.siteKey))
                  ) {
                    updated.push({ p, prevDocId: p.docId, prevOrigin: p.origin });
                    p.docId = helloDocId;
                    p.origin = helloOrigin;
                    p.delivered = true;
                    handoffDirty = true;
                    msgs.push(promptMsgFor(p));
                  }
                }
                if (handoffDirty) {
                  const ok = await writeHandoffLocked();
                  if (!ok) {
                    for (const { p, prevDocId, prevOrigin } of updated) {
                      p.docId = prevDocId;
                      p.origin = prevOrigin;
                      p.delivered = false;
                    }
                    return [] as BgToAutoSaveMessage[];
                  }
                }
                return msgs;
              });
              if (
                helloEpoch === wipeEpoch &&
                helloTabEpoch === (tabWipeEpochs.get(helloTabId) ?? 0)
              ) {
                for (const m of toDeliver) post(port, m);
              }
            }
            return;
          }

          if (!session.docId) return;

          if (msg.t === 'choice') {
            const choiceEpoch = wipeEpoch;
            const choiceTabId = session.tabId;
            const choiceTabEpoch = tabWipeEpochs.get(choiceTabId) ?? 0;
            const choiceDocId = session.docId;
            const choiceOrigin = session.origin;
            // Single-use consume immediately under lock so concurrent clicks or SW restarts cannot replay it.
            const p = await withPendingMapLock(async () => {
              if (
                choiceEpoch !== wipeEpoch ||
                choiceTabEpoch !== (tabWipeEpochs.get(choiceTabId) ?? 0)
              ) {
                return null;
              }
              const map = await readPendingMap();
              let handoffDirty = await hydrateHandoffLocked(map);
              const found = prompted.get(msg.attemptId);
              const matched =
                found &&
                found.tabId === choiceTabId &&
                found.docId === choiceDocId &&
                found.origin === choiceOrigin
                  ? found
                  : null;
              if (matched && prompted.delete(msg.attemptId)) handoffDirty = true;
              if (handoffDirty) await writeHandoffLocked();
              return matched;
            });
            if (!p) {
              return;
            }
            if (msg.choice === 'dismiss') {
              await deletePendingEntry(msg.attemptId);
              return;
            }
            if (msg.choice === 'edit') {
              const epoch = wipeEpoch;
              const editTabId = session.tabId;
              const tabEpoch = tabWipeEpochs.get(editTabId) ?? 0;
              const [enabled, auth] = await Promise.all([
                readEnabled(),
                deps.getSession().catch(() => null),
              ]);
              if (!enabled || !auth || epoch !== wipeEpoch || tabEpoch !== (tabWipeEpochs.get(editTabId) ?? 0)) {
                await deletePendingEntry(msg.attemptId);
                return;
              }
              const savedEdit = await withPendingMapLock(async () => {
                if (epoch !== wipeEpoch || tabEpoch !== (tabWipeEpochs.get(editTabId) ?? 0)) return false;
                const map = await readPendingMap();
                let handoffDirty = await hydrateHandoffLocked(map);
                const entry = map[msg.attemptId];
                const now = nowFn();
                if (!entry || entry.stamp !== auth.stamp || now >= entry.expiresAt) {
                  if (entry) {
                    delete map[msg.attemptId];
                    await writePendingMap(map);
                  }
                  if (prompted.delete(msg.attemptId)) handoffDirty = true;
                  if (pendingEdit?.attemptId === msg.attemptId) {
                    pendingEdit = null;
                    handoffDirty = true;
                  }
                  if (handoffDirty) await writeHandoffLocked();
                  return false;
                }
                const nextExpiresAt = Math.max(entry.expiresAt, now + AUTOSAVE_EDIT_TTL_MS);
                if (nextExpiresAt !== entry.expiresAt) {
                  map[msg.attemptId] = { ...entry, expiresAt: nextExpiresAt };
                  const wroteMap = await writePendingMap(map);
                  if (!wroteMap) return false;
                }
                const prevEdit = pendingEdit;
                pendingEdit = {
                  attemptId: msg.attemptId,
                  tabId: p.tabId,
                  origin: p.origin,
                  host: p.host,
                  actionHint: p.actionHint,
                  target: p.target,
                  expiresAt: nextExpiresAt,
                };
                const wroteHandoff = await writeHandoffLocked();
                if (!wroteHandoff) {
                  pendingEdit = prevEdit;
                  return false;
                }
                return true;
              });
              if (!savedEdit || epoch !== wipeEpoch || tabEpoch !== (tabWipeEpochs.get(editTabId) ?? 0)) {
                return;
              }
              await openTrustedPopup();
              return;
            }
            if (msg.choice === 'never') {
              const current = await readNeverList();
              const key = inlineSiteKeyFromUrl(p.origin, regDomain) ?? p.siteKey;
              if (!current.includes(key) && current.length < SAVE_NEVER_MAX) {
                await ext.storage.local
                  .set({ [LOCAL_SAVE_NEVER]: [...current, key] })
                  .catch(() => {});
              }
              await deletePendingEntry(msg.attemptId);
              await broadcastState();
              return;
            }
            // choice === 'save'
            const candidate = await openCandidate(msg.attemptId);
            await deletePendingEntry(msg.attemptId);
            if (!candidate || !deps.saveCreate || !deps.saveUpdate) {
              post(port, { t: 'saved', attemptId: msg.attemptId, outcome: 'failed' });
              return;
            }
            const res =
              p.target.kind === 'save'
                ? await deps.saveCreate(buildAutoSaveCreateChanges(p.origin, candidate))
                : await deps.saveUpdate(
                    p.target.itemId,
                    p.target.baseRevision,
                    buildAutoSaveUpdateChanges(
                      p.actionHint,
                      p.target.hasExistingUsername ? 'present' : '',
                      candidate,
                    ),
                  );
            post(port, {
              t: 'saved',
              attemptId: msg.attemptId,
              outcome: mapSaveResultToOutcome(p.target.kind, res),
            });
            return;
          }

          if (msg.docId !== session.docId) return;

          if (msg.t === 'pagehide') {
            // Keep pending entries alive across classic navigation; TTL/hello/tabUpdated settle them.
            return;
          }

          if (msg.t === 'attempt') {
            if (msg.origin !== session.origin) return;
            const valid = validateAutoSaveAttempt(msg);
            if (!valid.ok) return;
            if (!limiter.allow(session.tabId, msg.docId)) return;

            const epoch = wipeEpoch;
            const attemptTabId = session.tabId;
            const tabEpoch = tabWipeEpochs.get(attemptTabId) ?? 0;
            const [enabled, auth, neverSave] = await Promise.all([
              readEnabled(),
              deps.getSession().catch(() => null),
              checkNeverSave(freshUrl),
            ]);
            if (
              !enabled ||
              !auth ||
              neverSave ||
              epoch !== wipeEpoch ||
              tabEpoch !== (tabWipeEpochs.get(attemptTabId) ?? 0)
            ) {
              return;
            }

            const candidate: AutoSaveCandidate = {
              username: msg.username,
              password: msg.password,
              ...(msg.newPassword !== undefined ? { newPassword: msg.newPassword } : {}),
            };
            let box: string;
            try {
              box = await sealForDevice(
                autoSavePurpose(msg.attemptId),
                JSON.stringify(candidate),
                auth.userKey,
                auth.binding,
              );
            } catch {
              return;
            }
            if (epoch !== wipeEpoch || tabEpoch !== (tabWipeEpochs.get(attemptTabId) ?? 0)) return;
            const now = nowFn();
            const entry: AutoSavePendingEntry = {
              tabId: attemptTabId,
              frameId: 0,
              docId: msg.docId,
              origin: session.origin,
              url: stripFragment(msg.url) ?? freshUrl,
              actionHint: msg.actionHint,
              box,
              stamp: auth.stamp,
              createdAt: now,
              expiresAt: now + TEMP_TTL_MS,
              state: 'confirming',
              isSpa: msg.isSpa === true,
            };
            await withPendingMapLock(async () => {
              if (epoch !== wipeEpoch || tabEpoch !== (tabWipeEpochs.get(attemptTabId) ?? 0)) return;
              const map = await readPendingMap();
              map[msg.attemptId] = entry;
              // Fail closed if storage.session.set fails: drop silently, retain no plaintext.
              await writePendingMap(map);
            });
            return;
          }

          if (msg.t === 'observe') {
            if (prompted.has(msg.attemptId)) return;
            const obsTabId = session.tabId;
            await applyPendingEvaluations((id, entry, now) => {
              if (id !== msg.attemptId || entry.tabId !== obsTabId || entry.docId !== msg.docId) return null;
              return evaluateObserveSignal(entry, msg, now);
            });
          }
        })
        .catch(() => {
          closePort();
        });
    });
  }

  async function handleMessage(req: BgAutoSaveRequest): Promise<BgAutoSaveResponse> {
    if (req.type === 'getSaveNever') {
      const neverList = await readNeverList();
      const parsed = parsePageUrl(req.pageUrl);
      const siteKey = parsed ? inlineSiteKeyFromUrl(req.pageUrl, regDomain) : null;
      const neverSave = parsed ? isSitePaused(siteKey, parsed.host, neverList) : false;
      return { ok: true, neverList, neverCount: neverList.length, siteKey, neverSave };
    }
    if (req.type === 'removeSaveNever') {
      const key = normalizeRawSiteKey(req.siteKey);
      if (!key) return { ok: false, error: 'invalid_site' };
      const next = (await readNeverList()).filter((e) => e !== key);
      try {
        await ext.storage.local.set({ [LOCAL_SAVE_NEVER]: next });
      } catch {
        return { ok: false, error: 'storage_failed' };
      }
      await broadcastState();
      return { ok: true, neverList: next, neverCount: next.length, siteKey: null, neverSave: false };
    }
    if (req.type === 'consumeAutoSaveEdit') {
      const epoch = wipeEpoch;
      const pe = await withPendingMapLock(async () => {
        if (epoch !== wipeEpoch) return null;
        const map = await readPendingMap();
        let handoffDirty = await hydrateHandoffLocked(map, { keepExpiredEdit: true });
        const cur = pendingEdit;
        if (cur) {
          pendingEdit = null;
          handoffDirty = true;
        }
        if (handoffDirty) await writeHandoffLocked();
        return cur;
      });
      if (!pe) return { ok: true, edit: null };
      if (nowFn() >= pe.expiresAt) {
        await deletePendingEntry(pe.attemptId);
        return { ok: false, error: 'expired' };
      }
      const auth = await deps.getSession().catch(() => null);
      if (!auth) {
        await wipeAll();
        return { ok: false, error: 'locked' };
      }
      const candidate = await openCandidate(pe.attemptId);
      await deletePendingEntry(pe.attemptId);
      if (!candidate) {
        return { ok: false, error: 'expired' };
      }
      return {
        ok: true,
        edit: {
          attemptId: pe.attemptId,
          kind: pe.target.kind,
          itemId: pe.target.kind === 'update' ? pe.target.itemId : null,
          host: pe.host,
          origin: pe.origin,
          name: pe.host,
          username: candidate.username,
          password: candidate.newPassword ?? candidate.password,
          actionHint: pe.actionHint,
        },
      };
    }
    return { ok: false, error: 'invalid_site' };
  }

  async function reset(): Promise<void> {
    await wipeAll();
    await syncScriptRegistration(false);
    for (const port of [...sessions.keys()]) {
      post(port, { t: 'close' });
      sessions.delete(port);
      try {
        port.disconnect();
      } catch {}
    }
  }

  return {
    handleAutoSavePort,
    handleMessage,
    recordFill,
    openCandidate,
    sweepExpired,
    wipeAll: () => wipeAll(),
    notifyStateChanged: broadcastState,
    syncScriptRegistration,
    reconcileScriptRegistration,
    reset,
    rateLimiter: limiter,
  };
}
