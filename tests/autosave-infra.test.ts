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
import { LOCAL_INLINE_SETTINGS } from '../src/platform/storage-keys.js';
import {
  ALARM_AUTOSAVE_SWEEP,
  AUTOSAVE_DOC_COOLDOWN_MS,
  AUTOSAVE_MAX_PASSWORD_LEN,
  AUTOSAVE_MAX_URL_LEN,
  AUTOSAVE_MAX_USERNAME_LEN,
  AUTOSAVE_PORT,
  AUTOSAVE_RATE_WINDOW_MS,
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
