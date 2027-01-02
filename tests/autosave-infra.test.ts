import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  classifySubmissionForm,
  createSubmitDeduper,
  extractErrorIndicator,
  hasOtpChallengeInSnapshot,
  isSubmitLikeText,
  type AutoSaveFieldInput,
} from '../src/content/autosave.js';
import {
  autoSavePurpose,
  createAutoSaveHandler,
  createAutoSaveRateLimiter,
  evaluateClassicHello,
  evaluateObserveSignal,
  evaluateTabUrlChange,
  isUrlChanged,
  parseAutoSaveMessage,
  validateAutoSaveAttempt,
} from '../src/background/autosave.js';
import { randomBytes } from '../src/crypto/bytes.js';
import type { UnwrappedUserKey } from '../src/crypto/vault.js';
import type { FieldSnapshot } from '../src/content/field-policy.js';
import type { ExtPort, ExtSender, TabChangeInfo, TabInfo, WebExtApi } from '../src/platform/ext.js';
import { LOCAL_INLINE_SETTINGS, LOCAL_SAVE_NEVER } from '../src/platform/storage-keys.js';
import { INJECT_OPEN_TABS_MAX } from '../src/background/inline.js';
import {
  ALARM_AUTOSAVE_SWEEP,
  AUTOSAVE_DOC_COOLDOWN_MS,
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
  SESSION_AUTOSAVE_PENDING,
  SUBMIT_DEDUPE_MS,
  TEMP_TTL_MS,
  type AutoSaveDecision,
  type AutoSavePendingEntry,
  type BgToAutoSaveMessage,
} from '../src/types/autosave.js';

function snap(overrides: Partial<FieldSnapshot> = {}): FieldSnapshot {
  return {
    tagName: 'INPUT',
    inputType: 'text',
    autocomplete: '',
    name: 'username',
    id: 'user',
    placeholder: '',
    ariaLabel: '',
    disabled: false,
    readOnly: false,
    hidden: false,
    ariaHidden: false,
    inert: false,
    hasNkIgnore: false,
    hasBwIgnore: false,
    formAutocomplete: '',
    formRole: '',
    hasCaptchaWrapper: false,
    hasPassword: true,
    isLoginForm: true,
    isSignup: false,
    isPasswordChange: false,
    ...overrides,
  };
}

function field(value: string, overrides: Partial<FieldSnapshot> = {}): AutoSaveFieldInput {
  return { snapshot: snap(overrides), value };
}

function makeFakeUserKey(): UnwrappedUserKey {
  return { version: 2, rawKey: randomBytes(32) } as UnwrappedUserKey;
}

function makeFakePort(name: string, sender: ExtSender) {
  const sent: unknown[] = [];
  const msgListeners: Array<(msg: unknown) => void> = [];
  const discListeners: Array<() => void> = [];
  let disconnected = false;
  const port: ExtPort = {
    name,
    sender,
    postMessage(m) {
      sent.push(m);
    },
    disconnect() {
      if (disconnected) return;
      disconnected = true;
      for (const cb of discListeners) cb();
    },
    onMessage: { addListener: (cb) => msgListeners.push(cb) },
    onDisconnect: { addListener: (cb) => discListeners.push(cb) },
  };
  return {
    port,
    sent,
    isDisconnected: () => disconnected,
    emit(msg: unknown) {
      for (const cb of msgListeners) cb(msg);
    },
  };
}

async function waitFor(cond: () => boolean, label: string, timeoutMs = 5000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!cond()) {
    if (Date.now() >= deadline) {
      throw new Error(`Timed out waiting for ${label}`);
    }
    await new Promise((resolve) => setTimeout(resolve, 2));
  }
}

function hasPendingEntry(session: Map<string, unknown>, attemptId: string): boolean {
  const map = session.get(SESSION_AUTOSAVE_PENDING) as Record<string, AutoSavePendingEntry> | undefined;
  return Boolean(map && attemptId in map);
}

function hasStateMessage(sent: unknown[]): boolean {
  return sent.some((m) => (m as BgToAutoSaveMessage).t === 'state');
}

function makeMockExt(initialTabUrls: Record<number, string> = {}, initialLocal: Record<string, unknown> = {}) {
  const local = new Map<string, unknown>(Object.entries(initialLocal));
  const session = new Map<string, unknown>();
  const alarms = new Map<string, { when?: number }>();
  const registered = new Set<string>();
  const tabUrls = new Map<number, string>(Object.entries(initialTabUrls).map(([k, v]) => [Number(k), v]));
  const updatedListeners: Array<(tabId: number, info: TabChangeInfo, tab: TabInfo) => void> = [];
  const removedListeners: Array<(tabId: number) => void> = [];
  const permRemovedListeners: Array<(perms: { origins?: string[] }) => void> = [];
  let localWrites = 0;
  let sessionSetAttempts = 0;
  let failSessionSet = false;

  const ext: WebExtApi = {
    storage: {
      local: {
        async get(keys) {
          const out: Record<string, unknown> = {};
          if (!keys) {
            for (const [k, v] of local) out[k] = structuredClone(v);
            return out;
          }
          for (const k of Array.isArray(keys) ? keys : [keys]) {
            if (local.has(k)) out[k] = structuredClone(local.get(k));
          }
          return out;
        },
        async set(items) {
          localWrites++;
          for (const [k, v] of Object.entries(items)) local.set(k, structuredClone(v));
        },
        async remove(keys) {
          for (const k of Array.isArray(keys) ? keys : [keys]) local.delete(k);
        },
        async clear() {
          local.clear();
        },
      },
      session: {
        async get(keys) {
          const out: Record<string, unknown> = {};
          if (!keys) {
            for (const [k, v] of session) out[k] = structuredClone(v);
            return out;
          }
          for (const k of Array.isArray(keys) ? keys : [keys]) {
            if (session.has(k)) out[k] = structuredClone(session.get(k));
          }
          return out;
        },
        async set(items) {
          sessionSetAttempts++;
          if (failSessionSet) throw new Error('quota');
          for (const [k, v] of Object.entries(items)) session.set(k, structuredClone(v));
        },
        async remove(keys) {
          for (const k of Array.isArray(keys) ? keys : [keys]) session.delete(k);
        },
        async clear() {
          session.clear();
        },
      },
    },
    alarms: {
      create(name, info) {
        alarms.set(name, info);
      },
      async clear(name) {
        return alarms.delete(name);
      },
      onAlarm: { addListener() {} },
    },
    permissions: {
      async contains() { return true; },
      async request() { return true; },
      onRemoved: { addListener: (cb) => permRemovedListeners.push(cb) },
    },
    runtime: {
      id: 'nk-ext-id',
      getURL: (p) => `chrome-extension://nk-ext-id/${p}`,
      async sendMessage() { return undefined as never; },
      onMessage: { addListener() {} },
    },
    tabs: {
      async query() { return []; },
      async get(tabId) {
        const url = tabUrls.get(tabId);
        return url ? { id: tabId, url, active: true } : { id: tabId, active: false };
      },
      onUpdated: { addListener: (cb) => updatedListeners.push(cb) },
      onRemoved: { addListener: (cb) => removedListeners.push(cb) },
    },
    scripting: {
      async executeScript() { return []; },
      async registerContentScripts(scripts) {
        for (const s of scripts) registered.add(s.id);
      },
      async unregisterContentScripts(filter) {
        for (const id of filter?.ids ?? []) registered.delete(id);
      },
      async getRegisteredContentScripts(filter) {
        const ids = filter?.ids ?? [...registered];
        return ids.filter((id) => registered.has(id)).map((id) => ({ id }));
      },
    },
  };

  return {
    ext,
    local,
    session,
    alarms,
    registered,
    tabUrls,
    updatedListeners,
    removedListeners,
    permRemovedListeners,
    getLocalWrites: () => localWrites,
    getSessionSetAttempts: () => sessionSetAttempts,
    setFailSessionSet: (v: boolean) => { failSessionSet = v; },
  };
}

describe('autosave content classifier & helpers', () => {
  it('classifies login, signup, password-change, and rejects mismatches', () => {
    const login = classifySubmissionForm([
      field('SAVE10', { name: 'coupon', id: 'coupon' }),
      field('mira@example.test', { name: 'email', inputType: 'email' }),
      field('pw-1', { name: 'password', inputType: 'password' }),
    ]);
    assert.deepEqual(login, {
      ok: true,
      actionHint: 'login',
      username: 'mira@example.test',
      password: 'pw-1',
    });

    const signupOk = classifySubmissionForm([
      field('mira@example.test', { inputType: 'email', name: 'email' }),
      field('new-pw-9', { inputType: 'password', autocomplete: 'new-password' }),
      field('new-pw-9', { inputType: 'password', autocomplete: 'new-password' }),
    ]);
    assert.deepEqual(signupOk, {
      ok: true,
      actionHint: 'signup',
      username: 'mira@example.test',
      password: 'new-pw-9',
      newPassword: 'new-pw-9',
    });

    assert.deepEqual(
      classifySubmissionForm([
        field('mira@example.test', { inputType: 'email' }),
        field('new-pw-1', { inputType: 'password', autocomplete: 'new-password' }),
        field('new-pw-2', { inputType: 'password', autocomplete: 'new-password' }),
      ]),
      { ok: false, reason: 'confirm_mismatch' },
    );

    const changeOk = classifySubmissionForm([
      field('old-pw', { inputType: 'password', autocomplete: 'current-password' }),
      field('new-pw-22', { inputType: 'password', autocomplete: 'new-password' }),
      field('new-pw-22', { inputType: 'password', autocomplete: 'new-password' }),
    ]);
    assert.deepEqual(changeOk, {
      ok: true,
      actionHint: 'password-change',
      username: '',
      password: 'old-pw',
      newPassword: 'new-pw-22',
    });

    assert.deepEqual(
      classifySubmissionForm([
        field('old-pw', { inputType: 'password', autocomplete: 'current-password' }),
        field('new-a', { inputType: 'password', autocomplete: 'new-password' }),
        field('new-b', { inputType: 'password', autocomplete: 'new-password' }),
      ]),
      { ok: false, reason: 'confirm_mismatch' },
    );
  });

  it('excludes search, GET-without-password, OTP, CAPTCHA, empty password, and respects ignore attrs', () => {
    assert.deepEqual(
      classifySubmissionForm([field('q', { inputType: 'search', name: 'q' })]),
      { ok: false, reason: 'search' },
    );
    assert.deepEqual(
      classifySubmissionForm([field('hello', { inputType: 'text', name: 'q' })], { formMethod: 'GET' }),
      { ok: false, reason: 'search' },
    );
    assert.deepEqual(
      classifySubmissionForm([field('123456', { autocomplete: 'one-time-code', name: 'otp' })]),
      { ok: false, reason: 'otp' },
    );
    assert.deepEqual(
      classifySubmissionForm([field('pw', { inputType: 'password', hasCaptchaWrapper: true })]),
      { ok: false, reason: 'captcha' },
    );
    assert.deepEqual(
      classifySubmissionForm([field('', { inputType: 'password' })]),
      { ok: false, reason: 'no_password' },
    );
    assert.deepEqual(
      classifySubmissionForm([field('pw', { inputType: 'password', hasNkIgnore: true })]),
      { ok: false, reason: 'no_password' },
    );
    assert.equal(
      classifySubmissionForm([field('pw', { inputType: 'password', hasBwIgnore: true })], { honorBwIgnore: false }).ok,
      true,
    );
    assert.deepEqual(
      classifySubmissionForm([field('pw', { inputType: 'password', hasBwIgnore: true })], { honorBwIgnore: true }),
      { ok: false, reason: 'no_password' },
    );
  });

  it('dedupes submits within 500ms and detects OTP/submit/error indicators', () => {
    let t = 1000;
    const deduper = createSubmitDeduper(SUBMIT_DEDUPE_MS, () => t);
    assert.equal(deduper.shouldProcess('form-1'), true);
    t = 1499;
    assert.equal(deduper.shouldProcess('form-1'), false);
    assert.equal(deduper.shouldProcess('form-2'), true);
    t = 1500;
    assert.equal(deduper.shouldProcess('form-1'), true);

    assert.equal(hasOtpChallengeInSnapshot({ url: 'https://app.example.test/2fa' }), true);
    assert.equal(hasOtpChallengeInSnapshot({ hasOtpInput: true }), true);
    assert.equal(hasOtpChallengeInSnapshot({ url: 'https://app.example.test/home' }), false);
    assert.equal(isSubmitLikeText('Sign in'), true);
    assert.equal(isSubmitLikeText('Cancel'), false);
    assert.equal(extractErrorIndicator('Incorrect password'), true);
    assert.equal(extractErrorIndicator('Welcome back'), false);
  });
});

describe('autosave validation & rate limiting', () => {
  it('enforces size caps, URL checks, and per-doc / per-tab rate limits', () => {
    const base = {
      t: 'attempt' as const,
      attemptId: 'att-1',
      docId: 'doc-1',
      origin: 'https://app.example.test',
      url: 'https://app.example.test/login',
      actionHint: 'login' as const,
      username: 'mira',
      password: 'pw',
    };
    assert.equal(validateAutoSaveAttempt(base).ok, true);
    assert.equal(validateAutoSaveAttempt({ ...base, username: 'a'.repeat(AUTOSAVE_MAX_USERNAME_LEN + 1) }).ok, false);
    assert.equal(validateAutoSaveAttempt({ ...base, password: 'a'.repeat(AUTOSAVE_MAX_PASSWORD_LEN + 1) }).ok, false);
    assert.equal(validateAutoSaveAttempt({ ...base, url: 'https://app.example.test/' + 'a'.repeat(AUTOSAVE_MAX_URL_LEN) }).ok, false);
    assert.equal(validateAutoSaveAttempt({ ...base, url: 'chrome://settings' }).ok, false);
    assert.equal(validateAutoSaveAttempt({ ...base, password: '' }).ok, false);
    assert.equal(parseAutoSaveMessage({ t: 'attempt', username: 1 }), null);

    let t = 5000;
    const limiter = createAutoSaveRateLimiter(() => t);
    assert.equal(limiter.allow(1, 'd1'), true);
    t += AUTOSAVE_DOC_COOLDOWN_MS - 1;
    assert.equal(limiter.allow(1, 'd1'), false);
    t += 1;
    assert.equal(limiter.allow(1, 'd1'), true);
    for (let i = 2; i < AUTOSAVE_TAB_RATE_LIMIT; i++) {
      assert.equal(limiter.allow(1, `d${i}`), true);
    }
    assert.equal(limiter.allow(1, 'd-over'), false);
    t += AUTOSAVE_RATE_WINDOW_MS + 1;
    assert.equal(limiter.allow(1, 'd-after'), true);
  });
});

describe('autosave confirmation state machine (pure)', () => {
  const entry = (overrides: Partial<AutoSavePendingEntry> = {}): AutoSavePendingEntry => ({
    tabId: 1,
    frameId: 0,
    docId: 'doc-1',
    origin: 'https://app.example.test',
    url: 'https://app.example.test/login',
    actionHint: 'login',
    box: 'v1.aa.bb',
    stamp: '1:1',
    createdAt: 1000,
    expiresAt: 1000 + TEMP_TTL_MS,
    state: 'confirming',
    isSpa: false,
    ...overrides,
  });

  it('handles classic navigation success/failure and URL fragment stripping', () => {
    assert.equal(isUrlChanged('https://app.example.test/login#a', 'https://app.example.test/login#b'), false);
    assert.equal(isUrlChanged('https://app.example.test/login', 'https://app.example.test/dashboard'), true);
    assert.deepEqual(evaluateTabUrlChange(entry(), 'https://app.example.test/dashboard', 2000), {
      action: 'confirm',
      reason: 'classic_nav',
    });
    assert.deepEqual(evaluateTabUrlChange(entry(), 'https://app.example.test/2fa', 2000), {
      action: 'otp-defer',
      reason: 'otp_challenge',
    });
    assert.deepEqual(
      evaluateClassicHello(entry(), { url: 'https://app.example.test/home', hasVisiblePassword: false, hasOtpChallenge: false }, 2000),
      { action: 'confirm', reason: 'no_password_after_nav' },
    );
    assert.deepEqual(
      evaluateClassicHello(entry(), { url: 'https://app.example.test/login', hasVisiblePassword: true, hasOtpChallenge: false }, 2000),
      { action: 'drop', reason: 'classic_password_remained' },
    );
  });

  it('handles SPA success, error drop, classic/SPA timeouts, and OTP defer -> success/timeout', () => {
    const spa = entry({ isSpa: true });
    assert.deepEqual(
      evaluateObserveSignal(
        spa,
        { t: 'observe', attemptId: 'a', docId: 'doc-1', url: 'https://app.example.test/app', passwordGone: true, hasErrorIndicator: false, hasOtpChallenge: false, urlChanged: true, passwordCleared: false },
        2000,
      ),
      { action: 'confirm', reason: 'spa_success' },
    );
    assert.deepEqual(
      evaluateObserveSignal(
        spa,
        { t: 'observe', attemptId: 'a', docId: 'doc-1', url: 'https://app.example.test/login', passwordGone: false, hasErrorIndicator: true, hasOtpChallenge: false, urlChanged: false, passwordCleared: false },
        2000,
      ),
      { action: 'drop', reason: 'error_indicator' },
    );
    assert.deepEqual(
      evaluateObserveSignal(
        entry({ isSpa: false }),
        { t: 'observe', attemptId: 'a', docId: 'doc-1', url: 'https://app.example.test/login', passwordGone: false, hasErrorIndicator: false, hasOtpChallenge: false, urlChanged: false, passwordCleared: true },
        1000 + CONFIRM_CLASSIC_MS,
      ),
      { action: 'drop', reason: 'password_cleared_timeout' },
    );
    assert.deepEqual(
      evaluateObserveSignal(
        spa,
        { t: 'observe', attemptId: 'a', docId: 'doc-1', url: 'https://app.example.test/login', passwordGone: false, hasErrorIndicator: false, hasOtpChallenge: false, urlChanged: false, passwordCleared: false },
        1000 + CONFIRM_SPA_MS,
      ),
      { action: 'drop', reason: 'confirm_timeout' },
    );
    const deferred = entry({ isSpa: true, state: 'otp-defer' });
    assert.deepEqual(
      evaluateObserveSignal(
        deferred,
        { t: 'observe', attemptId: 'a', docId: 'doc-1', url: 'https://app.example.test/app', passwordGone: true, hasErrorIndicator: false, hasOtpChallenge: false, urlChanged: true, passwordCleared: false },
        25_000,
      ),
      { action: 'confirm', reason: 'otp_success' },
    );
    assert.deepEqual(
      evaluateObserveSignal(
        deferred,
        { t: 'observe', attemptId: 'a', docId: 'doc-1', url: 'https://app.example.test/2fa', passwordGone: false, hasErrorIndicator: false, hasOtpChallenge: true, urlChanged: false, passwordCleared: false },
        1000 + OTP_DEFER_MS,
      ),
      { action: 'drop', reason: 'otp_timeout' },
    );
  });
});

describe('autosave background encrypted drafts & lifecycle', () => {
  it('encrypts candidates in storage.session only, enforces zero plaintext, binding mismatch, TTL sweep, and wipes', async () => {
    let nowMs = 10_000;
    const userKey = makeFakeUserKey();
    let sessionCtx: { userKey: UnwrappedUserKey; binding: { serverUrl: string; email: string; deviceId: string }; stamp: string } | null = {
      userKey,
      binding: { serverUrl: 'https://vault.example.test', email: 'mira@example.test', deviceId: 'dev-1' },
      stamp: '1:1',
    };
    const decisions: AutoSaveDecision[] = [];
    const mock = makeMockExt(
      { 1: 'https://app.example.test/login', 2: 'https://other.example.test/login' },
      { [LOCAL_INLINE_SETTINGS]: { enabled: true, honorBwIgnore: false } },
    );

    const handler = createAutoSaveHandler({
      ext: mock.ext,
      now: () => nowMs,
      getSession: async () => sessionCtx,
      onDecision: (d) => decisions.push(d),
    });

    assert.equal(autoSavePurpose('att-1'), 'notchkey:autosave:v1:att-1');

    // Reject iframe sender (frameId !== 0).
    const iframePort = makeFakePort(AUTOSAVE_PORT, {
      id: 'nk-ext-id',
      frameId: 1,
      url: 'https://app.example.test/login',
      origin: 'https://app.example.test',
      tab: { id: 1, url: 'https://app.example.test/login', active: true },
    });
    handler.handleAutoSavePort(iframePort.port);
    await waitFor(() => iframePort.isDisconnected(), 'iframe port disconnect');
    assert.equal(iframePort.isDisconnected(), true);

    // Valid top-frame port on tab 1.
    const p1 = makeFakePort(AUTOSAVE_PORT, {
      id: 'nk-ext-id',
      frameId: 0,
      url: 'https://app.example.test/login',
      origin: 'https://app.example.test',
      tab: { id: 1, url: 'https://app.example.test/login', active: true },
    });
    handler.handleAutoSavePort(p1.port);
    p1.emit({
      t: 'hello',
      docId: 'doc-1',
      origin: 'https://app.example.test',
      url: 'https://app.example.test/login',
      hasVisiblePassword: true,
      hasOtpChallenge: false,
    });
    await waitFor(() => hasStateMessage(p1.sent), 'p1 hello state');

    const secretPw = 'SuperSecret-AutoSave-99!';
    const secretUser = 'mira.secret@example.test';
    p1.emit({
      t: 'attempt',
      attemptId: 'att-1',
      docId: 'doc-1',
      origin: 'https://app.example.test',
      url: 'https://app.example.test/login',
      actionHint: 'login',
      isSpa: true,
      username: secretUser,
      password: secretPw,
    });
    await waitFor(
      () => hasPendingEntry(mock.session, 'att-1') && mock.alarms.has(ALARM_AUTOSAVE_SWEEP),
      'att-1 pending entry',
    );

    // Stored ONLY in storage.session, encrypted, zero plaintext, zero storage.local writes.
    assert.equal(mock.getLocalWrites(), 0);
    const pendingMap = mock.session.get(SESSION_AUTOSAVE_PENDING) as Record<string, AutoSavePendingEntry>;
    assert.ok(pendingMap['att-1']);
    assert.match(pendingMap['att-1']!.box, /^v1\./);
    const serialized = JSON.stringify(pendingMap);
    assert.equal(serialized.includes(secretPw), false);
    assert.equal(serialized.includes(secretUser), false);
    assert.ok(mock.alarms.has(ALARM_AUTOSAVE_SWEEP));

    // Decrypt succeeds with matching session & binding.
    assert.deepEqual(await handler.openCandidate('att-1'), { username: secretUser, password: secretPw });

    // Stamp mismatch rejects and deletes pending entry.
    sessionCtx = { ...sessionCtx!, stamp: '2:2' };
    assert.equal(await handler.openCandidate('att-1'), null);
    assert.equal(mock.session.has(SESSION_AUTOSAVE_PENDING), false);

    // Storage write failure fails closed without crashing.
    sessionCtx = { ...sessionCtx, stamp: '2:2' };
    const sessionSetAttemptsBeforeFail = mock.getSessionSetAttempts();
    mock.setFailSessionSet(true);
    nowMs += AUTOSAVE_DOC_COOLDOWN_MS + 100;
    p1.emit({
      t: 'attempt',
      attemptId: 'att-fail',
      docId: 'doc-1',
      origin: 'https://app.example.test',
      url: 'https://app.example.test/login',
      actionHint: 'login',
      username: secretUser,
      password: secretPw,
    });
    await waitFor(
      () => mock.getSessionSetAttempts() > sessionSetAttemptsBeforeFail,
      'att-fail storage.session.set attempt',
    );
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(mock.session.has(SESSION_AUTOSAVE_PENDING), false);
    mock.setFailSessionSet(false);

    // 60s TTL sweep drops expired entry and emits non-secret decision.
    nowMs += AUTOSAVE_DOC_COOLDOWN_MS + 100;
    p1.emit({
      t: 'attempt',
      attemptId: 'att-ttl',
      docId: 'doc-1',
      origin: 'https://app.example.test',
      url: 'https://app.example.test/login',
      actionHint: 'login',
      username: secretUser,
      password: secretPw,
    });
    await waitFor(() => hasPendingEntry(mock.session, 'att-ttl'), 'att-ttl pending entry');
    assert.ok(mock.session.has(SESSION_AUTOSAVE_PENDING));
    nowMs += TEMP_TTL_MS;
    assert.equal(await handler.sweepExpired(), 1);
    assert.equal(mock.session.has(SESSION_AUTOSAVE_PENDING), false);
    assert.equal(decisions.at(-1)?.attemptId, 'att-ttl');
    assert.equal(decisions.at(-1)?.outcome, 'drop');
    assert.equal(decisions.at(-1)?.reason, 'ttl_expired');
    assert.equal(JSON.stringify(decisions).includes(secretPw), false);

    // Classic tab-close wipes tab pending entry.
    nowMs += AUTOSAVE_DOC_COOLDOWN_MS + 100;
    p1.emit({
      t: 'attempt',
      attemptId: 'att-tab',
      docId: 'doc-1',
      origin: 'https://app.example.test',
      url: 'https://app.example.test/login',
      actionHint: 'login',
      username: secretUser,
      password: secretPw,
    });
    await waitFor(() => hasPendingEntry(mock.session, 'att-tab'), 'att-tab pending entry');
    assert.ok(mock.session.has(SESSION_AUTOSAVE_PENDING));
    for (const cb of mock.removedListeners) cb(1);
    await waitFor(() => !mock.session.has(SESSION_AUTOSAVE_PENDING), 'tab-close wipe');
    assert.equal(mock.session.has(SESSION_AUTOSAVE_PENDING), false);

    // Lock wipes pending drafts and broadcasts locked state.
    const p2 = makeFakePort(AUTOSAVE_PORT, {
      id: 'nk-ext-id',
      frameId: 0,
      url: 'https://other.example.test/login',
      origin: 'https://other.example.test',
      tab: { id: 2, url: 'https://other.example.test/login', active: true },
    });
    handler.handleAutoSavePort(p2.port);
    p2.emit({
      t: 'hello',
      docId: 'doc-2',
      origin: 'https://other.example.test',
      url: 'https://other.example.test/login',
      hasVisiblePassword: true,
      hasOtpChallenge: false,
    });
    await waitFor(() => hasStateMessage(p2.sent), 'p2 hello state');
    p2.emit({
      t: 'attempt',
      attemptId: 'att-lock',
      docId: 'doc-2',
      origin: 'https://other.example.test',
      url: 'https://other.example.test/login',
      actionHint: 'login',
      username: secretUser,
      password: secretPw,
    });
    await waitFor(() => hasPendingEntry(mock.session, 'att-lock'), 'att-lock pending entry');
    assert.ok(mock.session.has(SESSION_AUTOSAVE_PENDING));

    sessionCtx = null;
    await handler.notifyStateChanged();
    assert.equal(mock.session.has(SESSION_AUTOSAVE_PENDING), false);
    assert.equal(
      (p2.sent.at(-1) as BgToAutoSaveMessage).t === 'state' &&
        (p2.sent.at(-1) as Extract<BgToAutoSaveMessage, { t: 'state' }>).locked,
      true,
    );

    // Script registration & reset / permission revocation cleanup.
    await handler.syncScriptRegistration(true);
    assert.equal(mock.registered.has(AUTOSAVE_SCRIPT_ID), true);
    for (const cb of mock.permRemovedListeners) cb({ origins: ['https://*/*'] });
    await waitFor(
      () => !mock.registered.has(AUTOSAVE_SCRIPT_ID) && p2.isDisconnected(),
      'permission revocation cleanup',
    );
    assert.equal(mock.registered.has(AUTOSAVE_SCRIPT_ID), false);
    assert.equal(p2.isDisconnected(), true);
  });

  it('runs classic nav and OTP-defer -> success transitions end-to-end without leaking secrets', async () => {
    let nowMs = 50_000;
    const decisions: AutoSaveDecision[] = [];
    const mock = makeMockExt(
      { 3: 'https://spa.example.test/login' },
      { [LOCAL_INLINE_SETTINGS]: { enabled: true, honorBwIgnore: false } },
    );
    const handler = createAutoSaveHandler({
      ext: mock.ext,
      now: () => nowMs,
      getSession: async () => ({
        userKey: makeFakeUserKey(),
        binding: { serverUrl: 'https://vault.example.test', email: 'mira@example.test', deviceId: 'dev-1' },
        stamp: '1:1',
      }),
      onDecision: (d) => decisions.push(d),
    });

    const p = makeFakePort(AUTOSAVE_PORT, {
      id: 'nk-ext-id',
      frameId: 0,
      url: 'https://spa.example.test/login',
      origin: 'https://spa.example.test',
      tab: { id: 3, url: 'https://spa.example.test/login', active: true },
    });
    handler.handleAutoSavePort(p.port);
    p.emit({
      t: 'hello',
      docId: 'doc-3',
      origin: 'https://spa.example.test',
      url: 'https://spa.example.test/login',
      hasVisiblePassword: true,
      hasOtpChallenge: false,
    });
    await waitFor(() => hasStateMessage(p.sent), 'doc-3 hello state');

    p.emit({
      t: 'attempt',
      attemptId: 'att-otp',
      docId: 'doc-3',
      origin: 'https://spa.example.test',
      url: 'https://spa.example.test/login',
      actionHint: 'login',
      isSpa: true,
      username: 'mira@example.test',
      password: 'VeryPrivatePassword!',
    });
    await waitFor(() => hasPendingEntry(mock.session, 'att-otp'), 'att-otp pending entry');

    p.emit({
      t: 'observe',
      attemptId: 'att-otp',
      docId: 'doc-3',
      url: 'https://spa.example.test/2fa',
      passwordGone: true,
      hasErrorIndicator: false,
      hasOtpChallenge: true,
      urlChanged: true,
      passwordCleared: false,
    });
    await waitFor(
      () => p.sent.some((m) => (m as BgToAutoSaveMessage).t === 'decision'),
      'att-otp defer decision',
    );
    assert.deepEqual(p.sent.at(-1), {
      t: 'decision',
      attemptId: 'att-otp',
      outcome: 'otp-defer',
      reason: 'otp_challenge',
    });

    nowMs += 10_000;
    p.emit({
      t: 'observe',
      attemptId: 'att-otp',
      docId: 'doc-3',
      url: 'https://spa.example.test/dashboard',
      passwordGone: true,
      hasErrorIndicator: false,
      hasOtpChallenge: false,
      urlChanged: true,
      passwordCleared: false,
    });
    await waitFor(
      () => decisions.length === 1 && !mock.session.has(SESSION_AUTOSAVE_PENDING),
      'att-otp confirm decision',
    );
    assert.deepEqual(p.sent.at(-1), {
      t: 'decision',
      attemptId: 'att-otp',
      outcome: 'confirm',
      reason: 'otp_success',
    });
    assert.equal(decisions.length, 1);
    assert.equal(decisions[0]?.outcome, 'confirm');
    assert.equal(JSON.stringify(decisions).includes('VeryPrivatePassword!'), false);
    assert.equal(mock.session.has(SESSION_AUTOSAVE_PENDING), false);
  });

  it('wipes pending drafts on broadcastState when disabled even with zero open ports', async () => {
    const mock = makeMockExt(
      { 10: 'https://classic.example.test/login' },
      { [LOCAL_INLINE_SETTINGS]: { enabled: true, honorBwIgnore: false } },
    );
    const handler = createAutoSaveHandler({
      ext: mock.ext,
      isUnlocked: async () => true,
      getSession: async () => ({
        userKey: makeFakeUserKey(),
        binding: { serverUrl: 'https://vault.example.test', email: 'mira@example.test', deviceId: 'dev-1' },
        stamp: '1:1',
      }),
    });

    const p = makeFakePort(AUTOSAVE_PORT, {
      id: 'nk-ext-id',
      frameId: 0,
      url: 'https://classic.example.test/login',
      origin: 'https://classic.example.test',
      tab: { id: 10, url: 'https://classic.example.test/login', active: true },
    });
    handler.handleAutoSavePort(p.port);
    p.emit({
      t: 'hello',
      docId: 'doc-10',
      origin: 'https://classic.example.test',
      url: 'https://classic.example.test/login',
      hasVisiblePassword: true,
      hasOtpChallenge: false,
    });
    await waitFor(() => hasStateMessage(p.sent), 'doc-10 hello state');
    p.emit({
      t: 'attempt',
      attemptId: 'att-dis',
      docId: 'doc-10',
      origin: 'https://classic.example.test',
      url: 'https://classic.example.test/login',
      actionHint: 'login',
      username: 'mira@example.test',
      password: 'ClassicPassword!',
    });
    await waitFor(() => hasPendingEntry(mock.session, 'att-dis'), 'att-dis pending entry');
    assert.ok(mock.session.has(SESSION_AUTOSAVE_PENDING));

    // Simulate classic-nav disconnect (zero open ports) followed by disabling the feature.
    p.port.disconnect();
    await new Promise((resolve) => setImmediate(resolve));
    assert.ok(mock.session.has(SESSION_AUTOSAVE_PENDING));

    await mock.ext.storage.local.set({ [LOCAL_INLINE_SETTINGS]: { enabled: false, honorBwIgnore: false } });
    await handler.notifyStateChanged();
    assert.equal(mock.session.has(SESSION_AUTOSAVE_PENDING), false);
    assert.equal(mock.alarms.has(ALARM_AUTOSAVE_SWEEP), false);
  });

  it('wipes pending drafts on broadcastState when locked even with zero open ports', async () => {
    let unlocked = true;
    const mock = makeMockExt(
      { 11: 'https://classic.example.test/login' },
      { [LOCAL_INLINE_SETTINGS]: { enabled: true, honorBwIgnore: false } },
    );
    const handler = createAutoSaveHandler({
      ext: mock.ext,
      isUnlocked: async () => unlocked,
      getSession: async () => ({
        userKey: makeFakeUserKey(),
        binding: { serverUrl: 'https://vault.example.test', email: 'mira@example.test', deviceId: 'dev-1' },
        stamp: '1:1',
      }),
    });

    const p = makeFakePort(AUTOSAVE_PORT, {
      id: 'nk-ext-id',
      frameId: 0,
      url: 'https://classic.example.test/login',
      origin: 'https://classic.example.test',
      tab: { id: 11, url: 'https://classic.example.test/login', active: true },
    });
    handler.handleAutoSavePort(p.port);
    p.emit({
      t: 'hello',
      docId: 'doc-11',
      origin: 'https://classic.example.test',
      url: 'https://classic.example.test/login',
      hasVisiblePassword: true,
      hasOtpChallenge: false,
    });
    await waitFor(() => hasStateMessage(p.sent), 'doc-11 hello state');
    p.emit({
      t: 'attempt',
      attemptId: 'att-lck',
      docId: 'doc-11',
      origin: 'https://classic.example.test',
      url: 'https://classic.example.test/login',
      actionHint: 'login',
      username: 'mira@example.test',
      password: 'ClassicPassword!',
    });
    await waitFor(() => hasPendingEntry(mock.session, 'att-lck'), 'att-lck pending entry');
    assert.ok(mock.session.has(SESSION_AUTOSAVE_PENDING));

    // Simulate classic-nav disconnect (zero open ports) followed by vault lock.
    p.port.disconnect();
    await new Promise((resolve) => setImmediate(resolve));
    assert.ok(mock.session.has(SESSION_AUTOSAVE_PENDING));

    unlocked = false;
    await handler.notifyStateChanged();
    assert.equal(mock.session.has(SESSION_AUTOSAVE_PENDING), false);
    assert.equal(mock.alarms.has(ALARM_AUTOSAVE_SWEEP), false);
  });
});

function createDeferred<T = void>() {
  let resolve!: (value: T | PromiseLike<T>) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function makeSeededPending(tabId: number, docId: string, origin: string, expiresAt: number): AutoSavePendingEntry {
  return {
    tabId,
    frameId: 0,
    docId,
    origin,
    url: `${origin}/login`,
    actionHint: 'login',
    box: 'v1.seed.seed',
    stamp: '1:1',
    createdAt: expiresAt - TEMP_TTL_MS,
    expiresAt,
    state: 'confirming',
    isSpa: false,
  };
}

function makeReadyPort(
  handler: ReturnType<typeof createAutoSaveHandler>,
  tabId: number,
  docId: string,
  origin: string,
) {
  const stateDeferred = createDeferred<void>();
  const fake = makeFakePort(AUTOSAVE_PORT, {
    id: 'nk-ext-id',
    frameId: 0,
    url: `${origin}/login`,
    origin,
    tab: { id: tabId, url: `${origin}/login`, active: true },
  });
  const origPost = fake.port.postMessage.bind(fake.port);
  fake.port.postMessage = (m) => {
    origPost(m);
    if ((m as BgToAutoSaveMessage).t === 'state') stateDeferred.resolve();
  };
  handler.handleAutoSavePort(fake.port);
  fake.emit({
    t: 'hello',
    docId,
    origin,
    url: `${origin}/login`,
    hasVisiblePassword: true,
    hasOtpChallenge: false,
  });
  return { ...fake, ready: stateDeferred.promise };
}

describe('autosave pending-map concurrency & serialization', () => {
  it('preserves both entries when two ports submit concurrent attempts', async () => {
    const userKey = makeFakeUserKey();
    const sessionCtx = {
      userKey,
      binding: { serverUrl: 'https://vault.example.test', email: 'mira@example.test', deviceId: 'dev-1' },
      stamp: '1:1',
    };
    const mock = makeMockExt(
      { 21: 'https://a.example.test/login', 22: 'https://b.example.test/login' },
      { [LOCAL_INLINE_SETTINGS]: { enabled: true, honorBwIgnore: false } },
    );

    let bothReadyForAttempt = false;
    let attemptGetSessions = 0;
    const bothInGetSession = createDeferred<void>();
    const releaseGetSessions = createDeferred<void>();

    const handler = createAutoSaveHandler({
      ext: mock.ext,
      now: () => 10_000,
      getSession: async () => {
        if (bothReadyForAttempt) {
          attemptGetSessions++;
          if (attemptGetSessions === 2) bothInGetSession.resolve();
          await releaseGetSessions.promise;
        }
        return sessionCtx;
      },
    });

    const p1 = makeReadyPort(handler, 21, 'doc-21', 'https://a.example.test');
    const p2 = makeReadyPort(handler, 22, 'doc-22', 'https://b.example.test');
    await Promise.all([p1.ready, p2.ready]);

    bothReadyForAttempt = true;

    const bothEncryptsDone = createDeferred<void>();
    let encryptsDone = 0;
    const origEncrypt = crypto.subtle.encrypt.bind(crypto.subtle);
    crypto.subtle.encrypt = (async (...args: Parameters<SubtleCrypto['encrypt']>) => {
      const res = await origEncrypt(...args);
      encryptsDone++;
      if (encryptsDone === 2) bothEncryptsDone.resolve();
      return res;
    }) as SubtleCrypto['encrypt'];

    const origSessionSet = mock.ext.storage.session.set.bind(mock.ext.storage.session);
    let armedSetDefer = false;
    let deferredFirstSet = false;
    let setCount = 0;
    const bothSetsDone = createDeferred<void>();
    mock.ext.storage.session.set = async (items) => {
      if (armedSetDefer && !deferredFirstSet) {
        deferredFirstSet = true;
        // Wait until both ports finish sealing so on unserialized code the second port reads and writes stale `{}` first.
        await bothEncryptsDone.promise;
        await new Promise<void>((resolve) => setImmediate(resolve));
      }
      await origSessionSet(items);
      setCount++;
      if (setCount === 2) bothSetsDone.resolve();
    };

    try {
      p1.emit({
        t: 'attempt',
        attemptId: 'att-race-1',
        docId: 'doc-21',
        origin: 'https://a.example.test',
        url: 'https://a.example.test/login',
        actionHint: 'login',
        username: 'one@example.test',
        password: 'Password-One-1!',
      });
      p2.emit({
        t: 'attempt',
        attemptId: 'att-race-2',
        docId: 'doc-22',
        origin: 'https://b.example.test',
        url: 'https://b.example.test/login',
        actionHint: 'login',
        username: 'two@example.test',
        password: 'Password-Two-2!',
      });

      await bothInGetSession.promise;
      armedSetDefer = true;
      releaseGetSessions.resolve();
      await bothEncryptsDone.promise;
      await bothSetsDone.promise;

      assert.equal(hasPendingEntry(mock.session, 'att-race-1'), true, 'att-race-1 must not be overwritten');
      assert.equal(hasPendingEntry(mock.session, 'att-race-2'), true, 'att-race-2 must not be overwritten');
    } finally {
      crypto.subtle.encrypt = origEncrypt;
      mock.ext.storage.session.set = origSessionSet;
    }
  });

  it('does not resurrect an expired entry when sweepExpired races an attempt write', async () => {
    let nowMs = 20_000;
    const sessionCtx = {
      userKey: makeFakeUserKey(),
      binding: { serverUrl: 'https://vault.example.test', email: 'mira@example.test', deviceId: 'dev-1' },
      stamp: '1:1',
    };
    const mock = makeMockExt(
      { 23: 'https://sweep.example.test/login' },
      { [LOCAL_INLINE_SETTINGS]: { enabled: true, honorBwIgnore: false } },
    );

    const handler = createAutoSaveHandler({
      ext: mock.ext,
      now: () => nowMs,
      getSession: async () => sessionCtx,
    });

    const p = makeReadyPort(handler, 23, 'doc-23', 'https://sweep.example.test');
    await p.ready;

    mock.session.set(SESSION_AUTOSAVE_PENDING, {
      'att-exp-old': makeSeededPending(99, 'doc-99', 'https://old.example.test', nowMs + 500),
    });

    const setEntered = createDeferred<void>();
    const releaseSet = createDeferred<void>();
    const setDone = createDeferred<void>();
    const origSet = mock.ext.storage.session.set.bind(mock.ext.storage.session);
    let intercepted = false;
    mock.ext.storage.session.set = async (items) => {
      const map = items[SESSION_AUTOSAVE_PENDING] as Record<string, AutoSavePendingEntry> | undefined;
      if (!intercepted && map && 'att-exp-new' in map) {
        intercepted = true;
        nowMs += 1_000; // att-exp-old is now expired while att-exp-new's write is in flight.
        setEntered.resolve();
        await releaseSet.promise;
        await origSet(items);
        setDone.resolve();
        return;
      }
      await origSet(items);
    };

    try {
      p.emit({
        t: 'attempt',
        attemptId: 'att-exp-new',
        docId: 'doc-23',
        origin: 'https://sweep.example.test',
        url: 'https://sweep.example.test/login',
        actionHint: 'login',
        username: 'mira@example.test',
        password: 'Password-New-3!',
      });

      await setEntered.promise;
      const sweepPromise = handler.sweepExpired();
      setImmediate(() => releaseSet.resolve());
      await Promise.all([setDone.promise, sweepPromise]);

      assert.equal(hasPendingEntry(mock.session, 'att-exp-old'), false, 'expired entry must not be resurrected');
      assert.equal(hasPendingEntry(mock.session, 'att-exp-new'), true, 'fresh attempt entry must survive sweep');
    } finally {
      mock.ext.storage.session.set = origSet;
    }
  });

  it('does not resurrect a closed tab entry when wipeTab races another tab attempt write', async () => {
    const nowMs = 30_000;
    const sessionCtx = {
      userKey: makeFakeUserKey(),
      binding: { serverUrl: 'https://vault.example.test', email: 'mira@example.test', deviceId: 'dev-1' },
      stamp: '1:1',
    };
    const mock = makeMockExt(
      { 24: 'https://tab1.example.test/login', 25: 'https://tab2.example.test/login' },
      { [LOCAL_INLINE_SETTINGS]: { enabled: true, honorBwIgnore: false } },
    );

    const handler = createAutoSaveHandler({
      ext: mock.ext,
      now: () => nowMs,
      getSession: async () => sessionCtx,
    });

    const p2 = makeReadyPort(handler, 25, 'doc-25', 'https://tab2.example.test');
    await p2.ready;

    mock.session.set(SESSION_AUTOSAVE_PENDING, {
      'att-tab1-old': makeSeededPending(24, 'doc-24', 'https://tab1.example.test', nowMs + TEMP_TTL_MS),
    });

    const setEntered = createDeferred<void>();
    const releaseSet = createDeferred<void>();
    const setDone = createDeferred<void>();
    const wipeMutated = createDeferred<void>();
    const origSet = mock.ext.storage.session.set.bind(mock.ext.storage.session);
    const origRemove = mock.ext.storage.session.remove.bind(mock.ext.storage.session);
    let intercepted = false;
    mock.ext.storage.session.set = async (items) => {
      const map = items[SESSION_AUTOSAVE_PENDING] as Record<string, AutoSavePendingEntry> | undefined;
      if (!intercepted && map && 'att-tab2-new' in map) {
        intercepted = true;
        setEntered.resolve();
        await releaseSet.promise;
        await origSet(items);
        setDone.resolve();
        return;
      }
      await origSet(items);
      if (intercepted) wipeMutated.resolve();
    };
    mock.ext.storage.session.remove = async (keys) => {
      await origRemove(keys);
      if (intercepted) wipeMutated.resolve();
    };

    try {
      p2.emit({
        t: 'attempt',
        attemptId: 'att-tab2-new',
        docId: 'doc-25',
        origin: 'https://tab2.example.test',
        url: 'https://tab2.example.test/login',
        actionHint: 'login',
        username: 'mira@example.test',
        password: 'Password-Tab2-4!',
      });

      await setEntered.promise;
      for (const cb of mock.removedListeners) cb(24);
      setImmediate(() => releaseSet.resolve());
      await Promise.all([setDone.promise, wipeMutated.promise]);

      assert.equal(hasPendingEntry(mock.session, 'att-tab1-old'), false, 'wiped tab entry must not be resurrected');
      assert.equal(hasPendingEntry(mock.session, 'att-tab2-new'), true, 'other tab attempt must be preserved');
    } finally {
      mock.ext.storage.session.set = origSet;
      mock.ext.storage.session.remove = origRemove;
    }
  });

  it('keeps lock fail-closed when an attempt write is already in flight', async () => {
    let unlocked = true;
    const sessionCtx = {
      userKey: makeFakeUserKey(),
      binding: { serverUrl: 'https://vault.example.test', email: 'mira@example.test', deviceId: 'dev-1' },
      stamp: '1:1',
    };
    const mock = makeMockExt(
      { 26: 'https://locka.example.test/login' },
      { [LOCAL_INLINE_SETTINGS]: { enabled: true, honorBwIgnore: false } },
    );

    const handler = createAutoSaveHandler({
      ext: mock.ext,
      now: () => 40_000,
      isUnlocked: async () => unlocked,
      getSession: async () => (unlocked ? sessionCtx : null),
    });

    const p = makeReadyPort(handler, 26, 'doc-26', 'https://locka.example.test');
    await p.ready;

    const setEntered = createDeferred<void>();
    const releaseSet = createDeferred<void>();
    const setDone = createDeferred<void>();
    const origSet = mock.ext.storage.session.set.bind(mock.ext.storage.session);
    let intercepted = false;
    mock.ext.storage.session.set = async (items) => {
      const map = items[SESSION_AUTOSAVE_PENDING] as Record<string, AutoSavePendingEntry> | undefined;
      if (!intercepted && map && 'att-lock-inflight' in map) {
        intercepted = true;
        setEntered.resolve();
        await releaseSet.promise;
        await origSet(items);
        setDone.resolve();
        return;
      }
      await origSet(items);
    };

    try {
      p.emit({
        t: 'attempt',
        attemptId: 'att-lock-inflight',
        docId: 'doc-26',
        origin: 'https://locka.example.test',
        url: 'https://locka.example.test/login',
        actionHint: 'login',
        username: 'mira@example.test',
        password: 'Password-Lock-A!',
      });

      await setEntered.promise;
      unlocked = false;
      const lockPromise = handler.notifyStateChanged();
      setImmediate(() => releaseSet.resolve());
      await Promise.all([setDone.promise, lockPromise]);

      assert.equal(mock.session.has(SESSION_AUTOSAVE_PENDING), false, 'lock must wipe in-flight pending entry');
      assert.equal(mock.alarms.has(ALARM_AUTOSAVE_SWEEP), false, 'lock must clear sweep alarm');
    } finally {
      mock.ext.storage.session.set = origSet;
    }
  });

  it('keeps lock fail-closed when an attempt pauses in getSession before lock completes', async () => {
    let unlocked = true;
    const staleSession = {
      userKey: makeFakeUserKey(),
      binding: { serverUrl: 'https://vault.example.test', email: 'mira@example.test', deviceId: 'dev-1' },
      stamp: '1:1',
    };
    const mock = makeMockExt(
      { 27: 'https://lockb.example.test/login' },
      { [LOCAL_INLINE_SETTINGS]: { enabled: true, honorBwIgnore: false } },
    );

    let pauseAttemptSession = false;
    const sessionEntered = createDeferred<void>();
    const releaseSession = createDeferred<void>();

    const handler = createAutoSaveHandler({
      ext: mock.ext,
      now: () => 50_000,
      isUnlocked: async () => unlocked,
      getSession: async () => {
        if (pauseAttemptSession) {
          pauseAttemptSession = false;
          sessionEntered.resolve();
          await releaseSession.promise;
          return staleSession;
        }
        return unlocked ? staleSession : null;
      },
    });

    const p = makeReadyPort(handler, 27, 'doc-27', 'https://lockb.example.test');
    await p.ready;

    pauseAttemptSession = true;
    const secondState = createDeferred<void>();
    let stateSeen = 0;
    const origPost = p.port.postMessage.bind(p.port);
    p.port.postMessage = (m) => {
      origPost(m);
      if ((m as BgToAutoSaveMessage).t === 'state') {
        stateSeen++;
        if (stateSeen === 2) secondState.resolve();
      }
    };

    p.emit({
      t: 'attempt',
      attemptId: 'att-lock-stale',
      docId: 'doc-27',
      origin: 'https://lockb.example.test',
      url: 'https://lockb.example.test/login',
      actionHint: 'login',
      username: 'mira@example.test',
      password: 'Password-Lock-B!',
    });

    await sessionEntered.promise;
    unlocked = false;
    await handler.notifyStateChanged();

    releaseSession.resolve();
    // Same-port hello queues behind the attempt handler, proving it finished without touching crypto mocks.
    p.emit({
      t: 'hello',
      docId: 'doc-27',
      origin: 'https://lockb.example.test',
      url: 'https://lockb.example.test/login',
      hasVisiblePassword: true,
      hasOtpChallenge: false,
    });
    await secondState.promise;
    assert.equal(mock.session.has(SESSION_AUTOSAVE_PENDING), false, 'stale attempt must not write after lock');
    assert.equal(mock.alarms.has(ALARM_AUTOSAVE_SWEEP), false, 'sweep alarm must stay cleared after lock');
  });

  it('returns null from openCandidate when wipeTab fires while getSession is paused', async () => {
    const sessionCtx = {
      userKey: makeFakeUserKey(),
      binding: { serverUrl: 'https://vault.example.test', email: 'mira@example.test', deviceId: 'dev-1' },
      stamp: '1:1',
    };
    const mock = makeMockExt(
      { 28: 'https://openwipe.example.test/login' },
      { [LOCAL_INLINE_SETTINGS]: { enabled: true, honorBwIgnore: false } },
    );

    let pauseOpenSession = false;
    const sessionEntered = createDeferred<void>();
    const releaseSession = createDeferred<void>();

    const handler = createAutoSaveHandler({
      ext: mock.ext,
      now: () => 60_000,
      getSession: async () => {
        if (pauseOpenSession) {
          pauseOpenSession = false;
          sessionEntered.resolve();
          await releaseSession.promise;
        }
        return sessionCtx;
      },
    });

    const p = makeReadyPort(handler, 28, 'doc-28', 'https://openwipe.example.test');
    await p.ready;

    const entryStored = createDeferred<void>();
    const origSet = mock.ext.storage.session.set.bind(mock.ext.storage.session);
    mock.ext.storage.session.set = async (items) => {
      await origSet(items);
      const map = items[SESSION_AUTOSAVE_PENDING] as Record<string, AutoSavePendingEntry> | undefined;
      if (map && 'att-open-wipe' in map) entryStored.resolve();
    };

    try {
      p.emit({
        t: 'attempt',
        attemptId: 'att-open-wipe',
        docId: 'doc-28',
        origin: 'https://openwipe.example.test',
        url: 'https://openwipe.example.test/login',
        actionHint: 'login',
        username: 'mira@example.test',
        password: 'Password-Open-Wipe!',
      });
      await entryStored.promise;

      pauseOpenSession = true;
      const openPromise = handler.openCandidate('att-open-wipe');
      await sessionEntered.promise;

      for (const cb of mock.removedListeners) cb(28);
      releaseSession.resolve();

      assert.equal(await openPromise, null, 'openCandidate must return null after tab wipe');
    } finally {
      mock.ext.storage.session.set = origSet;
    }
  });

  it('does not retain or post a prompt when vault locks during prepareAndPrompt listTargetCandidates', async () => {
    let unlocked = true;
    const sessionCtx = {
      userKey: makeFakeUserKey(),
      binding: { serverUrl: 'https://vault.example.test', email: 'mira@example.test', deviceId: 'dev-1' },
      stamp: '1:1',
    };
    const mock = makeMockExt(
      { 29: 'https://promptlock.example.test/login' },
      { [LOCAL_INLINE_SETTINGS]: { enabled: true, honorBwIgnore: false } },
    );

    const listEntered = createDeferred<void>();
    const releaseList = createDeferred<void>();

    const handler = createAutoSaveHandler({
      ext: mock.ext,
      now: () => 70_000,
      isUnlocked: async () => unlocked,
      getSession: async () => (unlocked ? sessionCtx : null),
      listTargetCandidates: async () => {
        listEntered.resolve();
        await releaseList.promise;
        return [];
      },
      saveCreate: async () => ({ kind: 'saved', id: 'x', copy: 'ok' }),
      saveUpdate: async () => ({ kind: 'saved', id: 'x', copy: 'ok' }),
    });

    const p = makeReadyPort(handler, 29, 'doc-29', 'https://promptlock.example.test');
    await p.ready;

    const entryStored = createDeferred<void>();
    const origSet = mock.ext.storage.session.set.bind(mock.ext.storage.session);
    mock.ext.storage.session.set = async (items) => {
      await origSet(items);
      const map = items[SESSION_AUTOSAVE_PENDING] as Record<string, AutoSavePendingEntry> | undefined;
      if (map && 'att-prompt-lock' in map) entryStored.resolve();
    };

    try {
      p.emit({
        t: 'attempt',
        attemptId: 'att-prompt-lock',
        docId: 'doc-29',
        origin: 'https://promptlock.example.test',
        url: 'https://promptlock.example.test/login',
        actionHint: 'login',
        isSpa: true,
        username: 'mira@example.test',
        password: 'Password-Prompt-Lock!',
      });
      await entryStored.promise;

      const unlockedState = createDeferred<void>();
      let statesAfterLock = 0;
      const origPost = p.port.postMessage.bind(p.port);
      p.port.postMessage = (m) => {
        origPost(m);
        if (!unlocked && (m as BgToAutoSaveMessage).t === 'state') {
          statesAfterLock++;
          if (statesAfterLock === 2) unlockedState.resolve();
        }
      };

      p.emit({
        t: 'observe',
        attemptId: 'att-prompt-lock',
        docId: 'doc-29',
        url: 'https://promptlock.example.test/dashboard',
        passwordGone: true,
        hasErrorIndicator: false,
        hasOtpChallenge: false,
        urlChanged: true,
        passwordCleared: false,
      });

      await listEntered.promise;
      unlocked = false;
      await handler.notifyStateChanged();

      releaseList.resolve();
      // Same-port hello drains behind observe/prepareAndPrompt on the port chain.
      p.emit({
        t: 'hello',
        docId: 'doc-29',
        origin: 'https://promptlock.example.test',
        url: 'https://promptlock.example.test/login',
        hasVisiblePassword: true,
        hasOtpChallenge: false,
      });
      await unlockedState.promise;

      assert.equal(
        p.sent.some((m) => (m as BgToAutoSaveMessage).t === 'prompt'),
        false,
        'no prompt message may be posted after vault lock',
      );
      assert.equal(mock.session.has(SESSION_AUTOSAVE_PENDING), false);
    } finally {
      mock.ext.storage.session.set = origSet;
    }
  });
});

describe('multi-tab injection on enabling autosave', () => {
  it('injects active tab first, skips ineligible and never-save sites, survives rejections, and respects cap', async () => {
    const mock = makeMockExt();
    mock.local.set(LOCAL_SAVE_NEVER, ['never.example.test']);
    const queriedTabs = [
      { id: 1, url: 'https://bg1.example.test/login', active: false },
      { id: 2, url: 'chrome://settings/', active: false },
      { id: 3, url: 'about:blank', active: false },
      { id: 4, url: 'moz-extension://xyz/index.html', active: false },
      { id: 5, url: 'file:///tmp/local.html', active: false },
      { id: 6, url: 'https://discarded.example.test/', active: false, discarded: true },
      { id: 7, url: 'https://never.example.test/login', active: false },
      { id: 8, url: 'https://rejects.example.test/login', active: false },
      { id: 9, url: 'http://active.example.test/login', active: true },
      { id: 10, url: 'https://bg2.example.test/login', active: false },
    ];

    const calls: Array<{ tabId: number; allFrames?: boolean; files?: string[]; world?: string }> = [];
    mock.ext.tabs!.query = async (info) => {
      assert.deepEqual(info, {});
      return queriedTabs;
    };
    (mock.ext.scripting as unknown as { executeScript: (arg: { target: { tabId: number; allFrames?: boolean }; files?: string[]; world?: string }) => Promise<unknown> }).executeScript = async (arg) => {
      calls.push({
        tabId: arg.target.tabId,
        allFrames: arg.target.allFrames,
        files: arg.files,
        world: arg.world,
      });
      if (arg.target.tabId === 8) throw new Error('cannot inject');
      return [];
    };

    const handler = createAutoSaveHandler({
      ext: mock.ext,
      getSession: async () => null,
      isUnlocked: async () => true,
      registrableDomain: () => null,
    });

    assert.equal(await handler.syncScriptRegistration(true), true);
    assert.deepEqual(
      calls.map((c) => c.tabId),
      [9, 1, 8, 10],
    );
    for (const c of calls) {
      assert.equal(c.allFrames, false);
      assert.deepEqual(c.files, [AUTOSAVE_SCRIPT_FILE]);
      assert.equal(c.world, 'ISOLATED');
    }

    // Verify custom isNeverSave callback and max-tab cap.
    const capMock = makeMockExt();
    const injectedIds: number[] = [];
    capMock.ext.tabs!.query = async () => [
      { id: 500, url: 'https://blocked-cb.example.test/', active: false },
      ...Array.from({ length: INJECT_OPEN_TABS_MAX + 3 }, (_, i) => ({
        id: 200 + i,
        url: `https://as${i}.example.test/`,
        active: i === INJECT_OPEN_TABS_MAX + 2,
      })),
    ];
    (capMock.ext.scripting as unknown as { executeScript: (arg: { target: { tabId: number } }) => Promise<unknown> }).executeScript = async (arg) => {
      injectedIds.push(arg.target.tabId);
      return [];
    };
    const capHandler = createAutoSaveHandler({
      ext: capMock.ext,
      getSession: async () => null,
      isUnlocked: async () => true,
      isNeverSave: async (url) => url.includes('blocked-cb.example.test'),
      registrableDomain: () => null,
    });
    assert.equal(await capHandler.syncScriptRegistration(true), true);
    assert.equal(injectedIds.length, INJECT_OPEN_TABS_MAX);
    assert.equal(injectedIds[0], 200 + INJECT_OPEN_TABS_MAX + 2);
    assert.equal(injectedIds.includes(500), false);
  });

  it('fails closed when isNeverSave rejects on one tab while injecting other eligible tabs', async () => {
    const mock = makeMockExt();
    const injectedIds: number[] = [];
    mock.ext.tabs!.query = async () => [
      { id: 1, url: 'https://ok-before.example.test/login', active: false },
      { id: 2, url: 'https://reject-policy.example.test/login', active: false },
      { id: 3, url: 'https://ok-after.example.test/login', active: false },
    ];
    (mock.ext.scripting as unknown as { executeScript: (arg: { target: { tabId: number } }) => Promise<unknown> }).executeScript = async (arg) => {
      injectedIds.push(arg.target.tabId);
      return [];
    };

    const handler = createAutoSaveHandler({
      ext: mock.ext,
      getSession: async () => null,
      isUnlocked: async () => true,
      isNeverSave: async (url) => {
        if (url.includes('reject-policy.example.test')) throw new Error('policy check failed');
        return false;
      },
      registrableDomain: () => null,
    });

    assert.equal(await handler.syncScriptRegistration(true), true);
    assert.deepEqual(injectedIds, [1, 3]);
  });
});
