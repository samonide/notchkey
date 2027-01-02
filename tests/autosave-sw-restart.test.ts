import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  createAutoSaveHandler,
  type AutoSaveTargetCandidate,
} from '../src/background/autosave.js';
import { randomBytes } from '../src/crypto/bytes.js';
import type { LoginChanges } from '../src/crypto/save.js';
import type { UnwrappedUserKey } from '../src/crypto/vault.js';
import type { ExtPort, ExtSender, TabChangeInfo, TabInfo, WebExtApi } from '../src/platform/ext.js';
import { LOCAL_INLINE_SETTINGS, LOCAL_SAVE_NEVER, SESSION_AUTOSAVE_HANDOFF } from '../src/platform/storage-keys.js';
import {
  AUTOSAVE_EDIT_TTL_MS,
  AUTOSAVE_PORT,
  SESSION_AUTOSAVE_PENDING,
  TEMP_TTL_MS,
  type BgToAutoSaveMessage,
} from '../src/types/autosave.js';

function makeFakeUserKey(): UnwrappedUserKey {
  return { version: 2, rawKey: randomBytes(32) } as UnwrappedUserKey;
}

function createDeferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function makeFakePort(name: string, sender: ExtSender) {
  const sent: BgToAutoSaveMessage[] = [];
  const msgListeners: Array<(msg: unknown) => void> = [];
  const discListeners: Array<() => void> = [];
  const waiters: Array<{ pred: (msg: BgToAutoSaveMessage) => boolean; done: () => void }> = [];
  let disconnected = false;

  const port: ExtPort = {
    name,
    sender,
    postMessage(m) {
      const msg = m as BgToAutoSaveMessage;
      sent.push(msg);
      for (let i = waiters.length - 1; i >= 0; i--) {
        if (waiters[i]!.pred(msg)) {
          const [w] = waiters.splice(i, 1);
          w!.done();
        }
      }
    },
    disconnect() {
      if (disconnected) return;
      disconnected = true;
      for (const cb of discListeners) cb();
    },
    onMessage: { addListener: (cb) => msgListeners.push(cb) },
    onDisconnect: { addListener: (cb) => discListeners.push(cb) },
  };

  function nextMessage(pred: (msg: BgToAutoSaveMessage) => boolean): Promise<void> {
    if (sent.some(pred)) return Promise.resolve();
    const d = createDeferred<void>();
    waiters.push({ pred, done: () => d.resolve() });
    return d.promise;
  }

  return {
    port,
    sent,
    emit(msg: unknown) {
      for (const cb of msgListeners) cb(msg);
    },
    nextMessage,
  };
}

function makeMockExt(
  initialTabUrls: Record<number, string> = {},
  initialLocal: Record<string, unknown> = {},
) {
  const local = new Map<string, unknown>(Object.entries(initialLocal));
  const session = new Map<string, unknown>();
  const alarms = new Map<string, { when?: number }>();
  const tabUrls = new Map<number, string>(
    Object.entries(initialTabUrls).map(([k, v]) => [Number(k), v]),
  );
  const removedListeners: Array<(tabId: number) => void> = [];
  const updatedListeners: Array<(tabId: number, info: TabChangeInfo, tab: TabInfo) => void> = [];
  const sessionWriteWaiters: Array<{ pred: () => boolean; done: () => void }> = [];
  let openPopupCalls = 0;
  const openPopupWaiters: Array<() => void> = [];

  function notifySessionWaiters() {
    for (let i = sessionWriteWaiters.length - 1; i >= 0; i--) {
      if (sessionWriteWaiters[i]!.pred()) {
        const [w] = sessionWriteWaiters.splice(i, 1);
        w!.done();
      }
    }
  }

  function waitForSession(pred: () => boolean): Promise<void> {
    if (pred()) return Promise.resolve();
    const d = createDeferred<void>();
    sessionWriteWaiters.push({ pred, done: () => d.resolve() });
    return d.promise;
  }

  function waitForOpenPopup(count: number): Promise<void> {
    if (openPopupCalls >= count) return Promise.resolve();
    const d = createDeferred<void>();
    const check = () => {
      if (openPopupCalls >= count) d.resolve();
      else openPopupWaiters.push(check);
    };
    openPopupWaiters.push(check);
    return d.promise;
  }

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
          for (const [k, v] of Object.entries(items)) session.set(k, structuredClone(v));
          notifySessionWaiters();
        },
        async remove(keys) {
          for (const k of Array.isArray(keys) ? keys : [keys]) session.delete(k);
          notifySessionWaiters();
        },
        async clear() {
          session.clear();
          notifySessionWaiters();
        },
      },
    },
    alarms: {
      async create(name, info) {
        alarms.set(name, info);
      },
      async clear(name) {
        return alarms.delete(name);
      },
      onAlarm: { addListener() {} },
    },
    permissions: {
      async contains() {
        return true;
      },
      async request() {
        return true;
      },
      onRemoved: { addListener() {} },
    },
    action: {
      async openPopup() {
        openPopupCalls++;
        const pending = openPopupWaiters.splice(0);
        for (const cb of pending) cb();
      },
    },
    tabs: {
      async query() {
        return [];
      },
      async get(tabId) {
        return { id: tabId, url: tabUrls.get(tabId) };
      },
      async create(info) {
        return { id: 99, url: info.url };
      },
      onUpdated: {
        addListener(cb) {
          updatedListeners.push(cb);
        },
      },
      onActivated: { addListener() {} },
      onRemoved: {
        addListener(cb) {
          removedListeners.push(cb);
        },
      },
    },
    runtime: {
      id: 'nk-ext-id',
      getURL: (p) => `chrome-extension://nk-ext-id/${p}`,
      async sendMessage() {
        return undefined as never;
      },
      onMessage: { addListener() {} },
    },
  };

  return {
    ext,
    local,
    session,
    alarms,
    tabUrls,
    removedListeners,
    updatedListeners,
    waitForSession,
    waitForOpenPopup,
    getOpenPopupCalls: () => openPopupCalls,
  };
}

function hasPendingEntry(session: Map<string, unknown>, attemptId: string): boolean {
  const map = session.get(SESSION_AUTOSAVE_PENDING) as Record<string, unknown> | undefined;
  return Boolean(map && attemptId in map);
}

function assertNoSecretsInNonPendingSessionKeys(
  session: Map<string, unknown>,
  forbiddenValues: string[],
): void {
  for (const [key, value] of session) {
    if (key === SESSION_AUTOSAVE_PENDING) continue;
    const serialized = JSON.stringify(value);
    for (const secret of forbiddenValues) {
      assert.equal(
        serialized.includes(secret),
        false,
        `session key "${key}" must not contain sensitive value`,
      );
    }
  }
}

async function drainMicrotasks(): Promise<void> {
  await new Promise<void>((resolve) => setImmediate(resolve));
  await new Promise<void>((resolve) => setImmediate(resolve));
}

function connectPort(
  handler: ReturnType<typeof createAutoSaveHandler>,
  tabId: number,
  origin: string,
) {
  const p = makeFakePort(AUTOSAVE_PORT, {
    id: 'nk-ext-id',
    frameId: 0,
    url: `${origin}/login`,
    tab: { id: tabId, url: `${origin}/login` },
  });
  handler.handleAutoSavePort(p.port);
  return p;
}

async function submitAndPromptSpa(
  mock: ReturnType<typeof makeMockExt>,
  handler: ReturnType<typeof createAutoSaveHandler>,
  opts: {
    tabId: number;
    docId: string;
    attemptId: string;
    origin: string;
    username: string;
    password: string;
  },
) {
  const p = connectPort(handler, opts.tabId, opts.origin);
  p.emit({
    t: 'hello',
    docId: opts.docId,
    origin: opts.origin,
    url: `${opts.origin}/login`,
    hasVisiblePassword: true,
    hasOtpChallenge: false,
  });
  await p.nextMessage((m) => m.t === 'state');

  p.emit({
    t: 'attempt',
    attemptId: opts.attemptId,
    docId: opts.docId,
    origin: opts.origin,
    url: `${opts.origin}/login`,
    actionHint: 'login',
    isSpa: true,
    username: opts.username,
    password: opts.password,
  });
  await mock.waitForSession(() => hasPendingEntry(mock.session, opts.attemptId));

  p.emit({
    t: 'observe',
    attemptId: opts.attemptId,
    docId: opts.docId,
    url: `${opts.origin}/dashboard`,
    passwordGone: true,
    hasErrorIndicator: false,
    hasOtpChallenge: false,
    urlChanged: true,
    passwordCleared: false,
  });
  await p.nextMessage((m) => m.t === 'prompt' && m.attemptId === opts.attemptId);
  return p;
}

describe('autosave MV3 service-worker restart handoff', () => {
  it('Case A: pendingEdit handoff survives SW restart, is single-use, and stores no secrets', async () => {
    let nowMs = 1_000;
    const userKey = makeFakeUserKey();
    const binding = { serverUrl: 'https://vault.example.test', email: 'm@example.test', deviceId: 'dev-1' };
    const mock = makeMockExt(
      { 1: 'https://northstar.example/login' },
      { [LOCAL_INLINE_SETTINGS]: { enabled: true } },
    );

    const makeHandler = () =>
      createAutoSaveHandler({
        ext: mock.ext,
        now: () => nowMs,
        isUnlocked: async () => true,
        getSession: async () => ({ userKey, binding, stamp: '1:1' }),
        listTargetCandidates: async () => [],
        hasNewLoginDraft: async () => false,
        saveCreate: async () => ({ kind: 'saved', id: 'new-1', copy: 'ok' }),
        saveUpdate: async () => ({ kind: 'saved', id: 'upd-1', copy: 'ok' }),
      });

    const h1 = makeHandler();
    const p1 = await submitAndPromptSpa(mock, h1, {
      tabId: 1,
      docId: 'd1',
      attemptId: 'att-sw-edit',
      origin: 'https://northstar.example',
      username: 'mira@northstar.example',
      password: 'VerySecretPassword!99',
    });

    p1.emit({ t: 'choice', attemptId: 'att-sw-edit', choice: 'edit' });
    await mock.waitForOpenPopup(1);
    assert.equal(mock.session.has(SESSION_AUTOSAVE_PENDING), true);
    assertNoSecretsInNonPendingSessionKeys(mock.session, [
      'mira@northstar.example',
      'VerySecretPassword!99',
    ]);

    // Simulate MV3 service-worker restart with a fresh handler sharing storage.session.
    const h2 = makeHandler();
    const consumed = await h2.handleMessage({ type: 'consumeAutoSaveEdit' });
    assert.deepEqual(consumed, {
      ok: true,
      edit: {
        attemptId: 'att-sw-edit',
        kind: 'save',
        itemId: null,
        host: 'northstar.example',
        origin: 'https://northstar.example',
        name: 'northstar.example',
        username: 'mira@northstar.example',
        password: 'VerySecretPassword!99',
        actionHint: 'login',
      },
    });

    assert.equal(mock.session.size, 0, 'all autosave session keys must be cleared after consume');
    const second = await h2.handleMessage({ type: 'consumeAutoSaveEdit' });
    assert.deepEqual(second, { ok: true, edit: null });
  });

  it('Case A2: pendingEdit after SW restart enforces TTL expiry, lock, sign-out reset, and tab close', async () => {
    let nowMs = 10_000;
    let unlocked = true;
    const userKey = makeFakeUserKey();
    const binding = { serverUrl: 'https://vault.example.test', email: 'm@example.test', deviceId: 'dev-1' };
    const mock = makeMockExt(
      { 1: 'https://northstar.example/login' },
      { [LOCAL_INLINE_SETTINGS]: { enabled: true } },
    );

    const makeHandler = () =>
      createAutoSaveHandler({
        ext: mock.ext,
        now: () => nowMs,
        isUnlocked: async () => unlocked,
        getSession: async () => (unlocked ? { userKey, binding, stamp: '1:1' } : null),
        listTargetCandidates: async () => [],
        hasNewLoginDraft: async () => false,
        saveCreate: async () => ({ kind: 'saved', id: 'new-1', copy: 'ok' }),
        saveUpdate: async () => ({ kind: 'saved', id: 'upd-1', copy: 'ok' }),
      });

    // 1. Expired after SW restart.
    const h1 = makeHandler();
    const p1 = await submitAndPromptSpa(mock, h1, {
      tabId: 1,
      docId: 'd1',
      attemptId: 'att-exp-sw',
      origin: 'https://northstar.example',
      username: 'mira@northstar.example',
      password: 'ExpiredSecretPassword!1',
    });
    p1.emit({ t: 'choice', attemptId: 'att-exp-sw', choice: 'edit' });
    await mock.waitForOpenPopup(1);

    nowMs += AUTOSAVE_EDIT_TTL_MS + 1;
    const h1Wake = makeHandler();
    const expRes = await h1Wake.handleMessage({ type: 'consumeAutoSaveEdit' });
    assert.deepEqual(expRes, { ok: false, error: 'expired' });
    assert.equal(mock.session.size, 0, 'expired pendingEdit must clear session keys');

    // 2. Locked after SW restart.
    nowMs = 100_000;
    const h2 = makeHandler();
    const p2 = await submitAndPromptSpa(mock, h2, {
      tabId: 1,
      docId: 'd1',
      attemptId: 'att-lock-sw',
      origin: 'https://northstar.example',
      username: 'mira@northstar.example',
      password: 'LockedSecretPassword!1',
    });
    p2.emit({ t: 'choice', attemptId: 'att-lock-sw', choice: 'edit' });
    await mock.waitForOpenPopup(2);

    unlocked = false;
    const h2Wake = makeHandler();
    await h2Wake.notifyStateChanged();
    assert.equal(mock.session.size, 0, 'lock must clear all autosave session keys');
    assert.deepEqual(await h2Wake.handleMessage({ type: 'consumeAutoSaveEdit' }), {
      ok: true,
      edit: null,
    });

    // 3. Tab close after SW restart.
    unlocked = true;
    nowMs = 200_000;
    const h3 = makeHandler();
    const p3 = await submitAndPromptSpa(mock, h3, {
      tabId: 1,
      docId: 'd1',
      attemptId: 'att-tab-sw',
      origin: 'https://northstar.example',
      username: 'mira@northstar.example',
      password: 'TabSecretPassword!1',
    });
    p3.emit({ t: 'choice', attemptId: 'att-tab-sw', choice: 'edit' });
    await mock.waitForOpenPopup(3);

    const h3Wake = makeHandler();
    for (const cb of mock.removedListeners) cb(1);
    await mock.waitForSession(() => mock.session.size === 0);
    assert.deepEqual(await h3Wake.handleMessage({ type: 'consumeAutoSaveEdit' }), {
      ok: true,
      edit: null,
    });

    // 4. Sign-out/reset after SW restart.
    nowMs = 300_000;
    const h4 = makeHandler();
    const p4 = await submitAndPromptSpa(mock, h4, {
      tabId: 1,
      docId: 'd1',
      attemptId: 'att-reset-sw',
      origin: 'https://northstar.example',
      username: 'mira@northstar.example',
      password: 'ResetSecretPassword!1',
    });
    p4.emit({ t: 'choice', attemptId: 'att-reset-sw', choice: 'edit' });
    await mock.waitForOpenPopup(4);

    const h4Wake = makeHandler();
    await h4Wake.reset();
    assert.equal(mock.session.size, 0, 'reset must clear all autosave session keys');
    assert.deepEqual(await h4Wake.handleMessage({ type: 'consumeAutoSaveEdit' }), {
      ok: true,
      edit: null,
    });
  });

  it('Case B1: prompted Save choice survives SW restart', async () => {
    const nowMs = 1_000;
    const userKey = makeFakeUserKey();
    const binding = { serverUrl: 'https://vault.example.test', email: 'm@example.test', deviceId: 'dev-1' };
    const mock = makeMockExt(
      { 2: 'https://save.example.test/login' },
      { [LOCAL_INLINE_SETTINGS]: { enabled: true } },
    );
    const created: LoginChanges[] = [];

    const makeHandler = () =>
      createAutoSaveHandler({
        ext: mock.ext,
        now: () => nowMs,
        isUnlocked: async () => true,
        getSession: async () => ({ userKey, binding, stamp: '1:1' }),
        listTargetCandidates: async () => [],
        hasNewLoginDraft: async () => false,
        saveCreate: async (changes) => {
          created.push(changes);
          return { kind: 'saved', id: 'item-new', copy: 'ok' };
        },
        saveUpdate: async () => ({ kind: 'saved', id: 'item-upd', copy: 'ok' }),
      });

    const h1 = makeHandler();
    await submitAndPromptSpa(mock, h1, {
      tabId: 2,
      docId: 'd2',
      attemptId: 'att-sw-save',
      origin: 'https://save.example.test',
      username: 'mira@save.example.test',
      password: 'SavePassword!1',
    });
    assertNoSecretsInNonPendingSessionKeys(mock.session, ['mira@save.example.test', 'SavePassword!1']);

    // SW restarts before user clicks Save; port reconnects with same tabId/docId/origin.
    const h2 = makeHandler();
    const p2 = connectPort(h2, 2, 'https://save.example.test');
    p2.emit({
      t: 'hello',
      docId: 'd2',
      origin: 'https://save.example.test',
      url: 'https://save.example.test/dashboard',
      hasVisiblePassword: false,
      hasOtpChallenge: false,
    });
    await p2.nextMessage((m) => m.t === 'state');

    p2.emit({ t: 'choice', attemptId: 'att-sw-save', choice: 'save' });
    await p2.nextMessage((m) => m.t === 'saved' && m.attemptId === 'att-sw-save');

    assert.deepEqual(
      p2.sent.find((m) => m.t === 'saved'),
      { t: 'saved', attemptId: 'att-sw-save', outcome: 'saved' },
    );
    assert.deepEqual(created, [
      {
        name: 'save.example.test',
        username: 'mira@save.example.test',
        password: 'SavePassword!1',
        uris: [{ was: null, uri: 'https://save.example.test/' }],
      },
    ]);
    assert.equal(mock.session.size, 0, 'all autosave session keys must be cleared after save');

    // Replayed duplicate choice is ignored.
    p2.emit({ t: 'choice', attemptId: 'att-sw-save', choice: 'save' });
    await drainMicrotasks();
    assert.equal(created.length, 1);
  });

  it('Case B2: prompted Update choice survives SW restart without storing existing username in pointer key', async () => {
    const nowMs = 1_000;
    const userKey = makeFakeUserKey();
    const binding = { serverUrl: 'https://vault.example.test', email: 'm@example.test', deviceId: 'dev-1' };
    const mock = makeMockExt(
      { 3: 'https://upd.example.test/login' },
      { [LOCAL_INLINE_SETTINGS]: { enabled: true } },
    );
    const updated: Array<{ itemId: string; baseRevision: string; changes: LoginChanges }> = [];
    const targets: AutoSaveTargetCandidate[] = [
      {
        id: 'item-42',
        username: 'mira@upd.example.test',
        revisionDate: '2026-12-31T00:00:00.000Z',
        isShared: false,
        deleted: false,
        viewPassword: true,
        reprompt: false,
        folderName: 'Work',
      },
    ];

    const makeHandler = () =>
      createAutoSaveHandler({
        ext: mock.ext,
        now: () => nowMs,
        isUnlocked: async () => true,
        getSession: async () => ({ userKey, binding, stamp: '1:1' }),
        listTargetCandidates: async () => targets,
        matchesItemPassword: async () => false,
        saveCreate: async () => ({ kind: 'saved', id: 'item-new', copy: 'ok' }),
        saveUpdate: async (itemId, baseRevision, changes) => {
          updated.push({ itemId, baseRevision, changes });
          return { kind: 'saved', id: itemId, copy: 'ok' };
        },
      });

    const h1 = makeHandler();
    await submitAndPromptSpa(mock, h1, {
      tabId: 3,
      docId: 'd3',
      attemptId: 'att-sw-upd',
      origin: 'https://upd.example.test',
      username: 'mira@upd.example.test',
      password: 'UpdatedPassword!2',
    });
    assertNoSecretsInNonPendingSessionKeys(mock.session, [
      'mira@upd.example.test',
      'UpdatedPassword!2',
    ]);

    const h2 = makeHandler();
    const p2 = connectPort(h2, 3, 'https://upd.example.test');
    p2.emit({
      t: 'hello',
      docId: 'd3',
      origin: 'https://upd.example.test',
      url: 'https://upd.example.test/dashboard',
      hasVisiblePassword: false,
      hasOtpChallenge: false,
    });
    await p2.nextMessage((m) => m.t === 'state');

    p2.emit({ t: 'choice', attemptId: 'att-sw-upd', choice: 'save' });
    await p2.nextMessage((m) => m.t === 'saved' && m.attemptId === 'att-sw-upd');

    assert.deepEqual(updated, [
      {
        itemId: 'item-42',
        baseRevision: '2026-12-31T00:00:00.000Z',
        changes: { password: 'UpdatedPassword!2' },
      },
    ]);
    assert.equal(mock.session.size, 0);
  });

  it('Case B3: prompted Dismiss, Never, and Edit choices survive SW restart', async () => {
    let nowMs = 1_000;
    const userKey = makeFakeUserKey();
    const binding = { serverUrl: 'https://vault.example.test', email: 'm@example.test', deviceId: 'dev-1' };
    const mock = makeMockExt(
      {
        4: 'https://dismiss.example.test/login',
        5: 'https://never.example.test/login',
        6: 'https://edit2.example.test/login',
      },
      { [LOCAL_INLINE_SETTINGS]: { enabled: true } },
    );

    const makeHandler = () =>
      createAutoSaveHandler({
        ext: mock.ext,
        now: () => nowMs,
        isUnlocked: async () => true,
        getSession: async () => ({ userKey, binding, stamp: '1:1' }),
        listTargetCandidates: async () => [],
        hasNewLoginDraft: async () => false,
        saveCreate: async () => ({ kind: 'saved', id: 'x', copy: 'ok' }),
        saveUpdate: async () => ({ kind: 'saved', id: 'x', copy: 'ok' }),
      });

    // Dismiss after SW restart.
    const h1 = makeHandler();
    await submitAndPromptSpa(mock, h1, {
      tabId: 4,
      docId: 'd4',
      attemptId: 'att-sw-dismiss',
      origin: 'https://dismiss.example.test',
      username: 'mira@dismiss.example.test',
      password: 'DismissPassword!1',
    });
    const h1Wake = makeHandler();
    const pDismiss = connectPort(h1Wake, 4, 'https://dismiss.example.test');
    pDismiss.emit({
      t: 'hello',
      docId: 'd4',
      origin: 'https://dismiss.example.test',
      url: 'https://dismiss.example.test/dashboard',
      hasVisiblePassword: false,
      hasOtpChallenge: false,
    });
    await pDismiss.nextMessage((m) => m.t === 'state');
    pDismiss.emit({ t: 'choice', attemptId: 'att-sw-dismiss', choice: 'dismiss' });
    await mock.waitForSession(() => mock.session.size === 0);

    // Edit after SW restart, then another SW restart before consumeAutoSaveEdit.
    nowMs = 10_000;
    const h2 = makeHandler();
    await submitAndPromptSpa(mock, h2, {
      tabId: 6,
      docId: 'd6',
      attemptId: 'att-sw-edit-chain',
      origin: 'https://edit2.example.test',
      username: 'mira@edit2.example.test',
      password: 'EditChainPassword!1',
    });
    const h2Wake = makeHandler();
    const pEdit = connectPort(h2Wake, 6, 'https://edit2.example.test');
    pEdit.emit({
      t: 'hello',
      docId: 'd6',
      origin: 'https://edit2.example.test',
      url: 'https://edit2.example.test/dashboard',
      hasVisiblePassword: false,
      hasOtpChallenge: false,
    });
    await pEdit.nextMessage((m) => m.t === 'state');
    pEdit.emit({ t: 'choice', attemptId: 'att-sw-edit-chain', choice: 'edit' });
    await mock.waitForOpenPopup(1);

    const h2Popup = makeHandler();
    const editRes = await h2Popup.handleMessage({ type: 'consumeAutoSaveEdit' });
    assert.equal(editRes.ok, true);
    assert.ok('edit' in editRes && editRes.edit);
    assert.equal(editRes.edit.password, 'EditChainPassword!1');
    assert.equal(mock.session.size, 0);

    // Never after SW restart.
    nowMs = 20_000;
    const h3 = makeHandler();
    await submitAndPromptSpa(mock, h3, {
      tabId: 5,
      docId: 'd5',
      attemptId: 'att-sw-never',
      origin: 'https://never.example.test',
      username: 'mira@never.example.test',
      password: 'NeverPassword!1',
    });
    const h3Wake = makeHandler();
    const pNever = connectPort(h3Wake, 5, 'https://never.example.test');
    pNever.emit({
      t: 'hello',
      docId: 'd5',
      origin: 'https://never.example.test',
      url: 'https://never.example.test/dashboard',
      hasVisiblePassword: false,
      hasOtpChallenge: false,
    });
    await pNever.nextMessage((m) => m.t === 'state');
    pNever.emit({ t: 'choice', attemptId: 'att-sw-never', choice: 'never' });
    await mock.waitForSession(() => mock.session.size === 0);
    assert.deepEqual(mock.local.get(LOCAL_SAVE_NEVER), ['never.example.test']);
  });

  it('Case B4: undelivered classic-nav prompt survives SW restart and TTL sweep clears persisted pointers', async () => {
    let nowMs = 1_000;
    const userKey = makeFakeUserKey();
    const binding = { serverUrl: 'https://vault.example.test', email: 'm@example.test', deviceId: 'dev-1' };
    const mock = makeMockExt(
      { 7: 'https://classic.example.test/login' },
      { [LOCAL_INLINE_SETTINGS]: { enabled: true } },
    );
    const created: LoginChanges[] = [];

    const readyDeferred = createDeferred<void>();
    let readyCount = 0;
    const makeHandler = () =>
      createAutoSaveHandler({
        ext: mock.ext,
        now: () => nowMs,
        isUnlocked: async () => true,
        getSession: async () => ({ userKey, binding, stamp: '1:1' }),
        listTargetCandidates: async () => [],
        hasNewLoginDraft: async () => false,
        saveCreate: async (changes) => {
          created.push(changes);
          return { kind: 'saved', id: 'c1', copy: 'ok' };
        },
        saveUpdate: async () => ({ kind: 'saved', id: 'c1', copy: 'ok' }),
        onDecision: (d) => {
          if (d.attemptId === 'att-classic-sw' && d.outcome === 'confirm') {
            readyCount++;
            readyDeferred.resolve();
          }
        },
      });

    // Submit on doc-old, disconnect port before classic navigation completes.
    const h1 = makeHandler();
    const pOld = connectPort(h1, 7, 'https://classic.example.test');
    pOld.emit({
      t: 'hello',
      docId: 'doc-old',
      origin: 'https://classic.example.test',
      url: 'https://classic.example.test/login',
      hasVisiblePassword: true,
      hasOtpChallenge: false,
    });
    await pOld.nextMessage((m) => m.t === 'state');
    pOld.emit({
      t: 'attempt',
      attemptId: 'att-classic-sw',
      docId: 'doc-old',
      origin: 'https://classic.example.test',
      url: 'https://classic.example.test/login',
      actionHint: 'login',
      isSpa: false,
      username: 'mira@classic.example.test',
      password: 'ClassicPassword!1',
    });
    await mock.waitForSession(() => hasPendingEntry(mock.session, 'att-classic-sw'));
    pOld.port.disconnect();

    // Tab navigates to /dashboard -> prepareAndPrompt stages undelivered prompt (no open port).
    mock.tabUrls.set(7, 'https://classic.example.test/dashboard');
    for (const cb of mock.updatedListeners) {
      cb(
        7,
        { url: 'https://classic.example.test/dashboard' },
        { id: 7, url: 'https://classic.example.test/dashboard' },
      );
    }
    await readyDeferred.promise;
    await mock.waitForSession(() => mock.session.has(SESSION_AUTOSAVE_HANDOFF));
    assert.equal(hasPendingEntry(mock.session, 'att-classic-sw'), true);

    // SW restarts before destination doc sends hello.
    const h2 = makeHandler();
    const pNew = connectPort(h2, 7, 'https://classic.example.test');
    pNew.emit({
      t: 'hello',
      docId: 'doc-new',
      origin: 'https://classic.example.test',
      url: 'https://classic.example.test/dashboard',
      hasVisiblePassword: false,
      hasOtpChallenge: false,
    });
    await pNew.nextMessage((m) => m.t === 'state');
    await drainMicrotasks();
    assert.equal(
      pNew.sent.some((m) => m.t === 'prompt' && m.attemptId === 'att-classic-sw'),
      true,
      'persisted undelivered classic-nav prompt must be delivered after SW restart',
    );
    assert.equal(readyCount, 1, 'persisted staged prompt must be delivered directly without re-confirming');
    pNew.emit({ t: 'choice', attemptId: 'att-classic-sw', choice: 'save' });
    await pNew.nextMessage((m) => m.t === 'saved' && m.attemptId === 'att-classic-sw');
    assert.equal(created.length, 1);
    assert.equal(mock.session.size, 0);

    // TTL sweep after SW restart clears persisted prompted pointer and pending entry.
    nowMs = 10_000;
    const h3 = makeHandler();
    await submitAndPromptSpa(mock, h3, {
      tabId: 7,
      docId: 'doc-sweep',
      attemptId: 'att-sweep-sw',
      origin: 'https://classic.example.test',
      username: 'mira@classic.example.test',
      password: 'SweepPassword!1',
    });
    nowMs += TEMP_TTL_MS + 1;
    const h3Wake = makeHandler();
    const dropped = await h3Wake.sweepExpired();
    assert.equal(dropped, 1);
    assert.equal(mock.session.size, 0);
  });

  it('Case C: post-lock wipeEpoch fencing prevents stale edit choice from resurrecting handoff state', async () => {
    const nowMs = 1_000;
    let unlocked = true;
    const userKey = makeFakeUserKey();
    const binding = { serverUrl: 'https://vault.example.test', email: 'm@example.test', deviceId: 'dev-1' };
    const mock = makeMockExt(
      { 8: 'https://fence.example.test/login' },
      { [LOCAL_INLINE_SETTINGS]: { enabled: true } },
    );

    const getSessionEntered = createDeferred<void>();
    const releaseGetSession = createDeferred<void>();
    let holdNextGetSession = false;

    const handler = createAutoSaveHandler({
      ext: mock.ext,
      now: () => nowMs,
      isUnlocked: async () => unlocked,
      getSession: async () => {
        if (holdNextGetSession) {
          holdNextGetSession = false;
          getSessionEntered.resolve();
          await releaseGetSession.promise;
          return { userKey, binding, stamp: '1:1' };
        }
        return unlocked ? { userKey, binding, stamp: '1:1' } : null;
      },
      listTargetCandidates: async () => [],
      hasNewLoginDraft: async () => false,
      saveCreate: async () => ({ kind: 'saved', id: 'f1', copy: 'ok' }),
      saveUpdate: async () => ({ kind: 'saved', id: 'f1', copy: 'ok' }),
    });

    const p = await submitAndPromptSpa(mock, handler, {
      tabId: 8,
      docId: 'd8',
      attemptId: 'att-fence-edit',
      origin: 'https://fence.example.test',
      username: 'mira@fence.example.test',
      password: 'FencePassword!1',
    });

    holdNextGetSession = true;
    p.emit({ t: 'choice', attemptId: 'att-fence-edit', choice: 'edit' });
    await getSessionEntered.promise;

    // Lock happens while choice: 'edit' is suspended in getSession.
    unlocked = false;
    await handler.notifyStateChanged();
    releaseGetSession.resolve();
    await drainMicrotasks();
    await drainMicrotasks();

    assert.equal(mock.session.has(SESSION_AUTOSAVE_PENDING), false);
    assert.equal(mock.session.has(SESSION_AUTOSAVE_HANDOFF), false);
    assert.equal(mock.getOpenPopupCalls(), 0);
  });

  it('Case D: corrupted handoff payload is pruned and handoff write failure fails closed', async () => {
    const nowMs = 1_000;
    const userKey = makeFakeUserKey();
    const binding = { serverUrl: 'https://vault.example.test', email: 'm@example.test', deviceId: 'dev-1' };
    const mock = makeMockExt(
      { 9: 'https://corrupt.example.test/login' },
      { [LOCAL_INLINE_SETTINGS]: { enabled: true } },
    );

    mock.session.set(SESSION_AUTOSAVE_HANDOFF, {
      prompted: { bad: { attemptId: 'wrong', tabId: -1 } },
      pendingEdit: 'not-an-object',
    });

    const makeHandler = () =>
      createAutoSaveHandler({
        ext: mock.ext,
        now: () => nowMs,
        isUnlocked: async () => true,
        getSession: async () => ({ userKey, binding, stamp: '1:1' }),
        listTargetCandidates: async () => [],
        hasNewLoginDraft: async () => false,
        saveCreate: async () => ({ kind: 'saved', id: 'x', copy: 'ok' }),
        saveUpdate: async () => ({ kind: 'saved', id: 'x', copy: 'ok' }),
      });

    const h1 = makeHandler();
    assert.equal(await h1.sweepExpired(), 0);
    assert.equal(mock.session.has(SESSION_AUTOSAVE_HANDOFF), false);

    // Fail closed if persisting SESSION_AUTOSAVE_HANDOFF throws.
    const origSet = mock.ext.storage.session.set.bind(mock.ext.storage.session);
    const handoffFailed = createDeferred<void>();
    mock.ext.storage.session.set = async (items) => {
      if (SESSION_AUTOSAVE_HANDOFF in items) {
        handoffFailed.resolve();
        throw new Error('session quota exceeded');
      }
      await origSet(items);
    };
    const h2 = makeHandler();
    const p = connectPort(h2, 9, 'https://corrupt.example.test');
    p.emit({
      t: 'hello',
      docId: 'd9',
      origin: 'https://corrupt.example.test',
      url: 'https://corrupt.example.test/login',
      hasVisiblePassword: true,
      hasOtpChallenge: false,
    });
    await p.nextMessage((m) => m.t === 'state');
    p.emit({
      t: 'attempt',
      attemptId: 'att-fail-handoff',
      docId: 'd9',
      origin: 'https://corrupt.example.test',
      url: 'https://corrupt.example.test/login',
      actionHint: 'login',
      isSpa: true,
      username: 'mira@corrupt.example.test',
      password: 'FailClosedPassword!1',
    });
    await mock.waitForSession(() => hasPendingEntry(mock.session, 'att-fail-handoff'));
    p.emit({
      t: 'observe',
      attemptId: 'att-fail-handoff',
      docId: 'd9',
      url: 'https://corrupt.example.test/dashboard',
      passwordGone: true,
      hasErrorIndicator: false,
      hasOtpChallenge: false,
      urlChanged: true,
      passwordCleared: false,
    });
    await handoffFailed.promise;
    await drainMicrotasks();
    mock.ext.storage.session.set = origSet;

    assert.equal(p.sent.some((m) => m.t === 'prompt'), false, 'unpersisted prompt must not be sent');
    assert.equal(mock.session.has(SESSION_AUTOSAVE_HANDOFF), false);
  });

  it('Case E: sweepExpired paused on handoff get cannot resurrect state after wipeAll/lock on a fresh SW', async () => {
    const nowMs = 1_000;
    let unlocked = true;
    const userKey = makeFakeUserKey();
    const binding = { serverUrl: 'https://vault.example.test', email: 'm@example.test', deviceId: 'dev-1' };
    const mock = makeMockExt(
      { 10: 'https://sweep-race.example.test/login' },
      { [LOCAL_INLINE_SETTINGS]: { enabled: true } },
    );

    const makeHandler = () =>
      createAutoSaveHandler({
        ext: mock.ext,
        now: () => nowMs,
        isUnlocked: async () => unlocked,
        getSession: async () => (unlocked ? { userKey, binding, stamp: '1:1' } : null),
        listTargetCandidates: async () => [],
        hasNewLoginDraft: async () => false,
        saveCreate: async () => ({ kind: 'saved', id: 's1', copy: 'ok' }),
        saveUpdate: async () => ({ kind: 'saved', id: 's1', copy: 'ok' }),
      });

    const h1 = makeHandler();
    const p1 = await submitAndPromptSpa(mock, h1, {
      tabId: 10,
      docId: 'd10',
      attemptId: 'att-sweep-race',
      origin: 'https://sweep-race.example.test',
      username: 'mira@sweep-race.example.test',
      password: 'SweepRacePassword!1',
    });
    p1.emit({ t: 'choice', attemptId: 'att-sweep-race', choice: 'edit' });
    await mock.waitForOpenPopup(1);
    assert.equal(mock.session.has(SESSION_AUTOSAVE_PENDING), true);
    assert.equal(mock.session.has(SESSION_AUTOSAVE_HANDOFF), true);

    const origGet = mock.ext.storage.session.get.bind(mock.ext.storage.session);
    const handoffGetEntered = createDeferred<void>();
    const releaseHandoffGet = createDeferred<void>();
    let paused = false;
    mock.ext.storage.session.get = async (keys) => {
      const requested = Array.isArray(keys) ? keys : keys ? [keys] : [];
      const res = await origGet(keys);
      if (!paused && requested.includes(SESSION_AUTOSAVE_HANDOFF)) {
        paused = true;
        handoffGetEntered.resolve();
        await releaseHandoffGet.promise;
      }
      return res;
    };

    // Fresh SW hydrates during sweepExpired() while handoff get is paused.
    const h2 = makeHandler();
    const sweepPromise = h2.sweepExpired();
    await handoffGetEntered.promise;

    // Lock triggers wipeAll(true) while sweepExpired() is suspended on storage.session.get.
    unlocked = false;
    const notifyPromise = h2.notifyStateChanged();
    await drainMicrotasks();
    releaseHandoffGet.resolve();

    assert.equal(await sweepPromise, 0);
    await notifyPromise;
    mock.ext.storage.session.get = origGet;

    assert.equal(mock.session.size, 0, 'session storage must be empty after lock/wipeAll');
    unlocked = true;
    assert.deepEqual(await h2.handleMessage({ type: 'consumeAutoSaveEdit' }), {
      ok: true,
      edit: null,
    });
  });

  it('Case F: mismatch-origin choice does not drop a valid pending prompt', async () => {
    const nowMs = 1_000;
    const userKey = makeFakeUserKey();
    const binding = { serverUrl: 'https://vault.example.test', email: 'm@example.test', deviceId: 'dev-1' };
    const mock = makeMockExt(
      {
        11: 'https://victim.example.test/login',
        12: 'https://attacker.example.test/login',
      },
      { [LOCAL_INLINE_SETTINGS]: { enabled: true } },
    );
    const created: LoginChanges[] = [];

    const handler = createAutoSaveHandler({
      ext: mock.ext,
      now: () => nowMs,
      isUnlocked: async () => true,
      getSession: async () => ({ userKey, binding, stamp: '1:1' }),
      listTargetCandidates: async () => [],
      hasNewLoginDraft: async () => false,
      saveCreate: async (changes) => {
        created.push(changes);
        return { kind: 'saved', id: 'v1', copy: 'ok' };
      },
      saveUpdate: async () => ({ kind: 'saved', id: 'v1', copy: 'ok' }),
    });

    const pVictim = await submitAndPromptSpa(mock, handler, {
      tabId: 11,
      docId: 'd-victim',
      attemptId: 'att-victim',
      origin: 'https://victim.example.test',
      username: 'mira@victim.example.test',
      password: 'VictimPassword!1',
    });

    const pAttacker = connectPort(handler, 12, 'https://attacker.example.test');
    pAttacker.emit({
      t: 'hello',
      docId: 'd-attacker',
      origin: 'https://attacker.example.test',
      url: 'https://attacker.example.test/login',
      hasVisiblePassword: false,
      hasOtpChallenge: false,
    });
    await pAttacker.nextMessage((m) => m.t === 'state');

    pAttacker.emit({ t: 'choice', attemptId: 'att-victim', choice: 'dismiss' });
    await drainMicrotasks();

    assert.equal(mock.session.has(SESSION_AUTOSAVE_HANDOFF), true, 'victim prompt must remain persisted');
    assert.equal(mock.session.has(SESSION_AUTOSAVE_PENDING), true, 'victim pending entry must remain');

    // Legitimate tab can still consume the prompt.
    pVictim.emit({ t: 'choice', attemptId: 'att-victim', choice: 'save' });
    await pVictim.nextMessage((m) => m.t === 'saved' && m.attemptId === 'att-victim');
    assert.equal(created.length, 1);
    assert.equal(mock.session.size, 0);
  });

  it('Case G: hello classic-nav prompt delivery is suppressed if wipeAll happens before post', async () => {
    const nowMs = 1_000;
    const userKey = makeFakeUserKey();
    const binding = { serverUrl: 'https://vault.example.test', email: 'm@example.test', deviceId: 'dev-1' };
    const mock = makeMockExt(
      { 13: 'https://hello-race.example.test/login' },
      { [LOCAL_INLINE_SETTINGS]: { enabled: true } },
    );
    const readyDeferred = createDeferred<void>();

    const makeHandler = () =>
      createAutoSaveHandler({
        ext: mock.ext,
        now: () => nowMs,
        isUnlocked: async () => true,
        getSession: async () => ({ userKey, binding, stamp: '1:1' }),
        listTargetCandidates: async () => [],
        hasNewLoginDraft: async () => false,
        saveCreate: async () => ({ kind: 'saved', id: 'h1', copy: 'ok' }),
        saveUpdate: async () => ({ kind: 'saved', id: 'h1', copy: 'ok' }),
        onDecision: (d) => {
          if (d.attemptId === 'att-hello-race' && d.outcome === 'confirm') {
            readyDeferred.resolve();
          }
        },
      });

    const h1 = makeHandler();
    const pOld = connectPort(h1, 13, 'https://hello-race.example.test');
    pOld.emit({
      t: 'hello',
      docId: 'doc-old',
      origin: 'https://hello-race.example.test',
      url: 'https://hello-race.example.test/login',
      hasVisiblePassword: true,
      hasOtpChallenge: false,
    });
    await pOld.nextMessage((m) => m.t === 'state');
    pOld.emit({
      t: 'attempt',
      attemptId: 'att-hello-race',
      docId: 'doc-old',
      origin: 'https://hello-race.example.test',
      url: 'https://hello-race.example.test/login',
      actionHint: 'login',
      isSpa: false,
      username: 'mira@hello-race.example.test',
      password: 'HelloRacePassword!1',
    });
    await mock.waitForSession(() => hasPendingEntry(mock.session, 'att-hello-race'));
    pOld.port.disconnect();

    mock.tabUrls.set(13, 'https://hello-race.example.test/dashboard');
    for (const cb of mock.updatedListeners) {
      cb(
        13,
        { url: 'https://hello-race.example.test/dashboard' },
        { id: 13, url: 'https://hello-race.example.test/dashboard' },
      );
    }
    await readyDeferred.promise;
    await mock.waitForSession(() => mock.session.has(SESSION_AUTOSAVE_HANDOFF));

    const origSet = mock.ext.storage.session.set.bind(mock.ext.storage.session);
    const handoffSetEntered = createDeferred<void>();
    const releaseHandoffSet = createDeferred<void>();
    let paused = false;
    mock.ext.storage.session.set = async (items) => {
      if (!paused && SESSION_AUTOSAVE_HANDOFF in items) {
        paused = true;
        handoffSetEntered.resolve();
        await releaseHandoffSet.promise;
      }
      await origSet(items);
    };

    const h2 = makeHandler();
    const pNew = connectPort(h2, 13, 'https://hello-race.example.test');
    pNew.emit({
      t: 'hello',
      docId: 'doc-new',
      origin: 'https://hello-race.example.test',
      url: 'https://hello-race.example.test/dashboard',
      hasVisiblePassword: false,
      hasOtpChallenge: false,
    });
    await handoffSetEntered.promise;

    const wipePromise = h2.wipeAll();
    releaseHandoffSet.resolve();
    await wipePromise;
    await drainMicrotasks();
    await drainMicrotasks();
    mock.ext.storage.session.set = origSet;

    assert.equal(pNew.sent.some((m) => m.t === 'prompt'), false, 'wiped classic-nav prompt must not be delivered');
    assert.equal(mock.session.size, 0);
  });
});
