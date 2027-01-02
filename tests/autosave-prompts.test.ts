import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  buildAutoSaveCreateChanges,
  buildAutoSaveUpdateChanges,
  chooseAutoSaveTarget,
  createAutoSaveHandler,
  hashFillCredentials,
  mapSaveResultToOutcome,
  type AutoSaveTargetCandidate,
} from '../src/background/autosave.js';
import { createBackgroundController } from '../src/background/controller.js';
import { createSaver, type SaveSession } from '../src/background/save.js';
import { promptTitleFor, savedOutcomeMessage } from '../src/content/autosave.js';
import { bytesToBase64, randomBytes, utf8ToBytes } from '../src/crypto/bytes.js';
import { encryptV1 } from '../src/crypto/enc-v1.js';
import { deriveMasterKey, hashMasterPassword, stretchMasterKey } from '../src/crypto/kdf.js';
import { wrapUserKeyWithPin } from '../src/crypto/pin.js';
import { encryptRefreshToken, sealForDevice } from '../src/crypto/token.js';
import type { RawCipher, UnwrappedUserKey } from '../src/crypto/vault.js';
import type { ExtPort, ExtSender, WebExtApi } from '../src/platform/ext.js';
import {
  LOCAL_ACCOUNT,
  LOCAL_INLINE_PAUSED,
  LOCAL_INLINE_SETTINGS,
  LOCAL_PIN_META,
  LOCAL_PIN_WRAP,
  LOCAL_SAVE_NEVER,
  LOCAL_SYNC_CACHE,
} from '../src/platform/storage-keys.js';
import {
  AUTOSAVE_PORT,
  SESSION_AUTOSAVE_PENDING,
  type BgToAutoSaveMessage,
} from '../src/types/autosave.js';
import { INLINE_PORT } from '../src/types/inline.js';

const ROOT = process.cwd();
const assets = {
  wasmBytes: fs.readFileSync(path.join(ROOT, 'out/core/notchkey_core.wasm')),
  pslBytes: new Uint8Array(fs.readFileSync(path.join(ROOT, 'out/core/psl.bin'))),
};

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
    postMessage(m) { sent.push(m); },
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
  const map = session.get(SESSION_AUTOSAVE_PENDING) as Record<string, unknown> | undefined;
  return Boolean(map && attemptId in map);
}

function hasPrompt(sent: unknown[], attemptId: string): boolean {
  return sent.some(
    (m) =>
      (m as BgToAutoSaveMessage).t === 'prompt' &&
      (m as Extract<BgToAutoSaveMessage, { t: 'prompt' }>).attemptId === attemptId,
  );
}

function hasSaved(sent: unknown[], attemptId: string): boolean {
  return sent.some(
    (m) =>
      (m as BgToAutoSaveMessage).t === 'saved' &&
      (m as Extract<BgToAutoSaveMessage, { t: 'saved' }>).attemptId === attemptId,
  );
}

function countStates(sent: unknown[]): number {
  return sent.filter((m) => (m as BgToAutoSaveMessage).t === 'state').length;
}

function makeMockExt(initialTabUrls: Record<number, string> = {}, initialLocal: Record<string, unknown> = {}) {
  const local = new Map<string, unknown>(Object.entries(initialLocal));
  const session = new Map<string, unknown>();
  const alarms = new Map<string, { when?: number }>();
  const registered = new Set<string>();
  const tabUrls = new Map<number, string>(Object.entries(initialTabUrls).map(([k, v]) => [Number(k), v]));
  const removedListeners: Array<(tabId: number) => void> = [];
  let sessionGetCalls = 0;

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
        async clear() { local.clear(); },
      },
      session: {
        async get(keys) {
          sessionGetCalls++;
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
        },
        async remove(keys) {
          for (const k of Array.isArray(keys) ? keys : [keys]) session.delete(k);
        },
        async clear() { session.clear(); },
      },
    },
    alarms: {
      create(name, info) { alarms.set(name, info); },
      async clear(name) { return alarms.delete(name); },
      onAlarm: { addListener() {} },
    },
    permissions: {
      async contains() { return true; },
      async request() { return true; },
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

  return { ext, local, session, alarms, registered, tabUrls, removedListeners, getSessionGetCalls: () => sessionGetCalls };
}

function cand(overrides: Partial<AutoSaveTargetCandidate> = {}): AutoSaveTargetCandidate {
  return {
    id: 'item-1',
    username: 'mira@example.test',
    revisionDate: '2026-12-31T00:00:00.000Z',
    isShared: false,
    deleted: false,
    viewPassword: true,
    reprompt: false,
    ...overrides,
  };
}

describe('autosave prompt targeting & changes builders', () => {
  it('handles create, single-match update, password-change update, and skips unsafe targets', () => {
    // No exact username match on login -> create new.
    assert.deepEqual(chooseAutoSaveTarget('login', 'new@example.test', [cand()]), { kind: 'save' });
    // Single exact editable match -> update.
    assert.deepEqual(chooseAutoSaveTarget('login', 'mira@example.test', [cand()]), {
      kind: 'update',
      itemId: 'item-1',
      baseRevision: '2026-12-31T00:00:00.000Z',
      existingUsername: 'mira@example.test',
    });
    // Multiple exact username matches -> skip (never guess overwrite).
    assert.deepEqual(
      chooseAutoSaveTarget('login', 'mira@example.test', [cand({ id: 'a' }), cand({ id: 'b' })]),
      { kind: 'skip', reason: 'ambiguous' },
    );
    // Shared / reprompt / viewPassword:false exact match -> skip.
    assert.deepEqual(chooseAutoSaveTarget('login', 'mira@example.test', [cand({ isShared: true })]), {
      kind: 'skip',
      reason: 'not_editable',
    });
    assert.deepEqual(chooseAutoSaveTarget('login', 'mira@example.test', [cand({ reprompt: true })]), {
      kind: 'skip',
      reason: 'not_editable',
    });
    assert.deepEqual(chooseAutoSaveTarget('login', 'mira@example.test', [cand({ viewPassword: false })]), {
      kind: 'skip',
      reason: 'not_editable',
    });
    // Password-change updates sole editable match.
    assert.deepEqual(chooseAutoSaveTarget('password-change', '', [cand()]), {
      kind: 'update',
      itemId: 'item-1',
      baseRevision: '2026-12-31T00:00:00.000Z',
      existingUsername: 'mira@example.test',
    });

    assert.deepEqual(
      buildAutoSaveCreateChanges('https://app.example.test', { username: 'mira', password: 'pw-1' }),
      {
        name: 'app.example.test',
        username: 'mira',
        password: 'pw-1',
        uris: [{ was: null, uri: 'https://app.example.test/' }],
      },
    );
    // Password-change keeps username and URIs untouched.
    assert.deepEqual(
      buildAutoSaveUpdateChanges('password-change', 'mira', {
        username: 'other',
        password: 'old',
        newPassword: 'new',
      }),
      { password: 'new' },
    );
    // Login update fills username only if existing username is empty.
    assert.deepEqual(
      buildAutoSaveUpdateChanges('login', '', { username: 'mira', password: 'new' }),
      { password: 'new', username: 'mira' },
    );
    assert.deepEqual(
      buildAutoSaveUpdateChanges('login', 'existing', { username: 'mira', password: 'new' }),
      { password: 'new' },
    );

    assert.equal(mapSaveResultToOutcome('save', { kind: 'saved', id: '1', copy: 'ok' }), 'saved');
    assert.equal(mapSaveResultToOutcome('update', { kind: 'saved', id: '1', copy: 'ok' }), 'updated');
    assert.equal(
      mapSaveResultToOutcome('update', { kind: 'changed', id: '1', revision: 'r2', changed: ['password'] }),
      'conflict',
    );
    assert.equal(mapSaveResultToOutcome('save', { kind: 'unsure', checkAfter: 1 }), 'pending');
    assert.equal(mapSaveResultToOutcome('save', { kind: 'notSaved', reason: 'offline', error: 'off' }), 'failed');

    assert.equal(promptTitleFor('save', 'app.example.test'), 'Save password for app.example.test?');
    assert.equal(promptTitleFor('update', 'app.example.test'), 'Update saved login for app.example.test?');
    assert.equal(savedOutcomeMessage('conflict'), 'Open notchkey to review');
  });
});

describe('autosave prompt/choice, suppression, and saveNever', () => {
  it('suppresses unchanged autofill digest, prompts on edited password, enforces no secrets, and persists saveNever', async () => {
    const userKey = makeFakeUserKey();
    const saveCalls: Array<{ kind: 'create' | 'update'; args: unknown }> = [];
    const mock = makeMockExt(
      { 1: 'https://app.example.test/login' },
      { [LOCAL_INLINE_SETTINGS]: { enabled: true, honorBwIgnore: false } },
    );

    const handler = createAutoSaveHandler({
      ext: mock.ext,
      getSession: async () => ({
        userKey,
        binding: { serverUrl: 'https://vault.example.test', email: 'mira@example.test', deviceId: 'dev-1' },
        stamp: '1:1',
      }),
      isUnlocked: async () => true,
      registrableDomain: (h) => (h.endsWith('example.test') ? 'example.test' : h),
      listTargetCandidates: async () => [cand()],
      hasNewLoginDraft: async () => false,
      saveCreate: async (changes) => {
        saveCalls.push({ kind: 'create', args: changes });
        return { kind: 'saved', id: 'new-1', copy: 'ok' };
      },
      saveUpdate: async (itemId, baseRevision, changes) => {
        saveCalls.push({ kind: 'update', args: { itemId, baseRevision, changes } });
        return { kind: 'saved', id: itemId, copy: 'ok' };
      },
    });

    const p = makeFakePort(AUTOSAVE_PORT, {
      id: 'nk-ext-id',
      frameId: 0,
      url: 'https://app.example.test/login',
      origin: 'https://app.example.test',
      tab: { id: 1, url: 'https://app.example.test/login', active: true },
    });
    handler.handleAutoSavePort(p.port);
    p.emit({
      t: 'hello',
      docId: 'doc-1',
      origin: 'https://app.example.test',
      url: 'https://app.example.test/login',
      hasVisiblePassword: true,
      hasOtpChallenge: false,
    });
    await waitFor(() => countStates(p.sent) === 1, 'doc-1 hello state');

    // 1. Autofill-unchanged suppression.
    await handler.recordFill({
      tabId: 1,
      url: 'https://app.example.test/login',
      username: 'mira@example.test',
      password: 'SamePassword-1!',
    });
    const d1 = await hashFillCredentials('https://app.example.test', 'mira@example.test', 'SamePassword-1!');
    const d2 = await hashFillCredentials('https://app.example.test', 'mira@example.test', 'EditedPassword-2!');
    assert.notEqual(d1, d2);

    p.emit({
      t: 'attempt',
      attemptId: 'att-same',
      docId: 'doc-1',
      origin: 'https://app.example.test',
      url: 'https://app.example.test/login',
      actionHint: 'login',
      isSpa: true,
      username: 'mira@example.test',
      password: 'SamePassword-1!',
    });
    await waitFor(() => hasPendingEntry(mock.session, 'att-same'), 'att-same pending entry');
    p.emit({
      t: 'observe',
      attemptId: 'att-same',
      docId: 'doc-1',
      url: 'https://app.example.test/dashboard',
      passwordGone: true,
      hasErrorIndicator: false,
      hasOtpChallenge: false,
      urlChanged: true,
      passwordCleared: false,
    });
    await waitFor(() => !hasPendingEntry(mock.session, 'att-same'), 'att-same suppression');
    assert.equal(p.sent.some((m) => (m as BgToAutoSaveMessage).t === 'prompt'), false);

    // 2. Edited password prompts generic update (zero secrets in prompt/result!).
    // Clear cooldown by using a second doc on same tab.
    p.emit({
      t: 'hello',
      docId: 'doc-2',
      origin: 'https://app.example.test',
      url: 'https://app.example.test/login',
      hasVisiblePassword: true,
      hasOtpChallenge: false,
    });
    await waitFor(() => countStates(p.sent) === 2, 'doc-2 hello state');
    p.emit({
      t: 'attempt',
      attemptId: 'att-edit',
      docId: 'doc-2',
      origin: 'https://app.example.test',
      url: 'https://app.example.test/login',
      actionHint: 'login',
      isSpa: true,
      username: 'mira@example.test',
      password: 'EditedPassword-2!',
    });
    await waitFor(() => hasPendingEntry(mock.session, 'att-edit'), 'att-edit pending entry');
    p.emit({
      t: 'observe',
      attemptId: 'att-edit',
      docId: 'doc-2',
      url: 'https://app.example.test/dashboard',
      passwordGone: true,
      hasErrorIndicator: false,
      hasOtpChallenge: false,
      urlChanged: true,
      passwordCleared: false,
    });
    await waitFor(() => hasPrompt(p.sent, 'att-edit'), 'att-edit prompt');
    const promptMsg = p.sent.find((m) => (m as BgToAutoSaveMessage).t === 'prompt') as Extract<
      BgToAutoSaveMessage,
      { t: 'prompt' }
    >;
    assert.deepEqual(promptMsg, {
      t: 'prompt',
      attemptId: 'att-edit',
      kind: 'update',
      host: 'app.example.test',
    });
    assert.equal(JSON.stringify(p.sent).includes('EditedPassword-2!'), false);
    assert.equal(JSON.stringify(p.sent).includes('mira@example.test'), false);

    p.emit({ t: 'choice', attemptId: 'att-edit', choice: 'save' });
    await waitFor(() => hasSaved(p.sent, 'att-edit'), 'att-edit saved');
    assert.equal(saveCalls.length, 1);
    assert.equal(saveCalls[0]?.kind, 'update');
    assert.deepEqual(p.sent.at(-1), { t: 'saved', attemptId: 'att-edit', outcome: 'updated' });
    assert.equal(mock.session.has(SESSION_AUTOSAVE_PENDING), false);

    // 3. "Never for this site" persists PSL key in saveNever and Settings remove clears it.
    p.emit({
      t: 'hello',
      docId: 'doc-3',
      origin: 'https://app.example.test',
      url: 'https://app.example.test/login',
      hasVisiblePassword: true,
      hasOtpChallenge: false,
    });
    await waitFor(() => countStates(p.sent) === 3, 'doc-3 hello state');
    p.emit({
      t: 'attempt',
      attemptId: 'att-never',
      docId: 'doc-3',
      origin: 'https://app.example.test',
      url: 'https://app.example.test/login',
      actionHint: 'login',
      isSpa: true,
      username: 'new@example.test',
      password: 'BrandNewPassword-3!',
    });
    await waitFor(() => hasPendingEntry(mock.session, 'att-never'), 'att-never pending entry');
    p.emit({
      t: 'observe',
      attemptId: 'att-never',
      docId: 'doc-3',
      url: 'https://app.example.test/dashboard',
      passwordGone: true,
      hasErrorIndicator: false,
      hasOtpChallenge: false,
      urlChanged: true,
      passwordCleared: false,
    });
    await waitFor(() => hasPrompt(p.sent, 'att-never'), 'att-never prompt');
    p.emit({ t: 'choice', attemptId: 'att-never', choice: 'never' });
    await waitFor(
      () => Array.isArray(mock.local.get(LOCAL_SAVE_NEVER)) && (mock.local.get(LOCAL_SAVE_NEVER) as string[]).includes('example.test'),
      'att-never saveNever persisted',
    );
    assert.deepEqual(mock.local.get(LOCAL_SAVE_NEVER), ['example.test']);

    const listRes = await handler.handleMessage({ type: 'getSaveNever', pageUrl: 'https://sub.example.test/' });
    assert.equal(listRes.ok, true);
    if (listRes.ok && 'neverList' in listRes) {
      assert.deepEqual(listRes.neverList, ['example.test']);
      assert.equal(listRes.neverSave, true);
    } else {
      assert.fail('expected neverList response');
    }
    const remRes = await handler.handleMessage({ type: 'removeSaveNever', siteKey: 'example.test' });
    assert.equal(remRes.ok, true);
    if (remRes.ok && 'neverList' in remRes) assert.deepEqual(remRes.neverList, []);
    else assert.fail('expected neverList response');
  });

  it('skips save prompt when a popup NEW_LOGIN draft already exists', async () => {
    let createCalls = 0;
    const mock = makeMockExt(
      { 1: 'https://app.example.test/login' },
      { [LOCAL_INLINE_SETTINGS]: { enabled: true, honorBwIgnore: false } },
    );
    const handler = createAutoSaveHandler({
      ext: mock.ext,
      getSession: async () => ({
        userKey: makeFakeUserKey(),
        binding: { serverUrl: 'https://vault.example.test', email: 'mira@example.test', deviceId: 'dev-1' },
        stamp: '1:1',
      }),
      isUnlocked: async () => true,
      listTargetCandidates: async () => [],
      hasNewLoginDraft: async () => true,
      saveCreate: async () => {
        createCalls++;
        return { kind: 'saved', id: 'x', copy: 'ok' };
      },
      saveUpdate: async () => ({ kind: 'saved', id: 'x', copy: 'ok' }),
    });

    const p = makeFakePort(AUTOSAVE_PORT, {
      id: 'nk-ext-id',
      frameId: 0,
      url: 'https://app.example.test/login',
      origin: 'https://app.example.test',
      tab: { id: 1, url: 'https://app.example.test/login', active: true },
    });
    handler.handleAutoSavePort(p.port);
    p.emit({
      t: 'hello',
      docId: 'doc-1',
      origin: 'https://app.example.test',
      url: 'https://app.example.test/login',
      hasVisiblePassword: true,
      hasOtpChallenge: false,
    });
    await waitFor(() => countStates(p.sent) === 1, 'doc-1 draft hello state');
    p.emit({
      t: 'attempt',
      attemptId: 'att-draft',
      docId: 'doc-1',
      origin: 'https://app.example.test',
      url: 'https://app.example.test/login',
      actionHint: 'login',
      isSpa: true,
      username: 'new@example.test',
      password: 'NewPassword!',
    });
    await waitFor(() => hasPendingEntry(mock.session, 'att-draft'), 'att-draft pending entry');
    p.emit({
      t: 'observe',
      attemptId: 'att-draft',
      docId: 'doc-1',
      url: 'https://app.example.test/dashboard',
      passwordGone: true,
      hasErrorIndicator: false,
      hasOtpChallenge: false,
      urlChanged: true,
      passwordCleared: false,
    });
    await waitFor(() => !hasPendingEntry(mock.session, 'att-draft'), 'att-draft suppression');
    assert.equal(p.sent.some((m) => (m as BgToAutoSaveMessage).t === 'prompt'), false);
    assert.equal(createCalls, 0);
  });

  it('broadcastState clears lastFills on lock even when zero pending drafts exist', async () => {
    const userKey = makeFakeUserKey();
    let unlocked = true;
    const mock = makeMockExt(
      { 1: 'https://app.example.test/login' },
      { [LOCAL_INLINE_SETTINGS]: { enabled: true, honorBwIgnore: false } },
    );
    const handler = createAutoSaveHandler({
      ext: mock.ext,
      getSession: async () =>
        unlocked
          ? {
              userKey,
              binding: { serverUrl: 'https://vault.example.test', email: 'mira@example.test', deviceId: 'dev-1' },
              stamp: '1:1',
            }
          : null,
      isUnlocked: async () => unlocked,
      listTargetCandidates: async () => [],
      hasNewLoginDraft: async () => false,
      saveCreate: async () => ({ kind: 'saved', id: 'x', copy: 'ok' }),
      saveUpdate: async () => ({ kind: 'saved', id: 'x', copy: 'ok' }),
    });

    await handler.recordFill({
      tabId: 1,
      url: 'https://app.example.test/login',
      username: 'mira@example.test',
      password: 'SamePassword-1!',
    });
    assert.equal(mock.session.has(SESSION_AUTOSAVE_PENDING), false);

    unlocked = false;
    await handler.notifyStateChanged();
    unlocked = true;

    const p = makeFakePort(AUTOSAVE_PORT, {
      id: 'nk-ext-id',
      frameId: 0,
      url: 'https://app.example.test/login',
      origin: 'https://app.example.test',
      tab: { id: 1, url: 'https://app.example.test/login', active: true },
    });
    handler.handleAutoSavePort(p.port);
    p.emit({
      t: 'hello',
      docId: 'doc-lock',
      origin: 'https://app.example.test',
      url: 'https://app.example.test/login',
      hasVisiblePassword: true,
      hasOtpChallenge: false,
    });
    await waitFor(() => countStates(p.sent) === 1, 'doc-lock hello state');
    p.emit({
      t: 'attempt',
      attemptId: 'att-after-lock',
      docId: 'doc-lock',
      origin: 'https://app.example.test',
      url: 'https://app.example.test/login',
      actionHint: 'login',
      isSpa: true,
      username: 'mira@example.test',
      password: 'SamePassword-1!',
    });
    await waitFor(() => hasPendingEntry(mock.session, 'att-after-lock'), 'att-after-lock pending entry');
    p.emit({
      t: 'observe',
      attemptId: 'att-after-lock',
      docId: 'doc-lock',
      url: 'https://app.example.test/dashboard',
      passwordGone: true,
      hasErrorIndicator: false,
      hasOtpChallenge: false,
      urlChanged: true,
      passwordCleared: false,
    });
    await waitFor(() => hasPrompt(p.sent, 'att-after-lock'), 'att-after-lock prompt');
    const promptMsg = p.sent.find((m) => (m as BgToAutoSaveMessage).t === 'prompt');
    assert.deepEqual(promptMsg, {
      t: 'prompt',
      attemptId: 'att-after-lock',
      kind: 'save',
      host: 'app.example.test',
    });
  });

  it('keeps an already-prompted entry alive across late observe/hello/tabUpdated until choice, TTL expiry, or lock', async () => {
    let nowMs = 10_000;
    let unlocked = true;
    const userKey = makeFakeUserKey();
    const saveCalls: Array<{ kind: 'create' | 'update'; args: unknown }> = [];
    const tabUpdatedListeners: Array<
      (tabId: number, info: { url?: string }, tab: { id?: number; url?: string; active?: boolean }) => void
    > = [];
    const mock = makeMockExt(
      { 1: 'https://app.example.test/login' },
      { [LOCAL_INLINE_SETTINGS]: { enabled: true, honorBwIgnore: false } },
    );
    mock.ext.tabs!.onUpdated = { addListener: (cb) => tabUpdatedListeners.push(cb) };

    let targetCandidateCalls = 0;
    const handler = createAutoSaveHandler({
      ext: mock.ext,
      now: () => nowMs,
      getSession: async () =>
        unlocked
          ? {
              userKey,
              binding: { serverUrl: 'https://vault.example.test', email: 'mira@example.test', deviceId: 'dev-1' },
              stamp: '1:1',
            }
          : null,
      isUnlocked: async () => unlocked,
      listTargetCandidates: async () => {
        targetCandidateCalls++;
        return [cand()];
      },
      hasNewLoginDraft: async () => false,
      saveCreate: async (changes) => {
        saveCalls.push({ kind: 'create', args: changes });
        return { kind: 'saved', id: 'new-1', copy: 'ok' };
      },
      saveUpdate: async (itemId, baseRevision, changes) => {
        saveCalls.push({ kind: 'update', args: { itemId, baseRevision, changes } });
        return { kind: 'saved', id: itemId, copy: 'ok' };
      },
    });

    const p = makeFakePort(AUTOSAVE_PORT, {
      id: 'nk-ext-id',
      frameId: 0,
      url: 'https://app.example.test/login',
      origin: 'https://app.example.test',
      tab: { id: 1, url: 'https://app.example.test/login', active: true },
    });
    handler.handleAutoSavePort(p.port);
    p.emit({
      t: 'hello',
      docId: 'doc-late',
      origin: 'https://app.example.test',
      url: 'https://app.example.test/login',
      hasVisiblePassword: true,
      hasOtpChallenge: false,
    });
    await waitFor(() => countStates(p.sent) === 1, 'doc-late hello state');

    // 1. Late duplicate observe (drop signal) + tabUpdated must NOT clobber prompted update toast.
    p.emit({
      t: 'attempt',
      attemptId: 'att-late',
      docId: 'doc-late',
      origin: 'https://app.example.test',
      url: 'https://app.example.test/login',
      actionHint: 'login',
      isSpa: true,
      username: 'mira@example.test',
      password: 'UpdatedPassword-1!',
    });
    await waitFor(() => hasPendingEntry(mock.session, 'att-late'), 'att-late pending entry');
    p.emit({
      t: 'observe',
      attemptId: 'att-late',
      docId: 'doc-late',
      url: 'https://app.example.test/dashboard',
      passwordGone: true,
      hasErrorIndicator: false,
      hasOtpChallenge: false,
      urlChanged: true,
      passwordCleared: false,
    });
    await waitFor(() => hasPrompt(p.sent, 'att-late'), 'att-late prompt');
    const msgsAfterFirst = p.sent.filter((m) => {
      const t = (m as BgToAutoSaveMessage).t;
      return t === 'decision' || t === 'prompt';
    }) as BgToAutoSaveMessage[];
    assert.deepEqual(msgsAfterFirst.map((m) => m.t), ['decision', 'prompt']);
    assert.deepEqual(msgsAfterFirst[1], {
      t: 'prompt',
      attemptId: 'att-late',
      kind: 'update',
      host: 'app.example.test',
    });

    // Late 2nd observe that evaluates to drop (error_indicator), plus tabUpdated URL change.
    const sessionGetsBeforeLate = mock.getSessionGetCalls();
    p.emit({
      t: 'observe',
      attemptId: 'att-late',
      docId: 'doc-late',
      url: 'https://app.example.test/login',
      passwordGone: false,
      hasErrorIndicator: true,
      hasOtpChallenge: false,
      urlChanged: false,
      passwordCleared: false,
    });
    for (const cb of tabUpdatedListeners) {
      cb(1, { url: 'https://app.example.test/account' }, { id: 1, url: 'https://app.example.test/account', active: true });
    }
    await waitFor(
      () => mock.getSessionGetCalls() >= sessionGetsBeforeLate + 2,
      'att-late late observe and tabUpdated sweep',
    );
    await new Promise((resolve) => setImmediate(resolve));

    // No duplicate decision or prompt emitted after prompted entry is live.
    const msgsAfterLate = p.sent.filter((m) => {
      const t = (m as BgToAutoSaveMessage).t;
      return t === 'decision' || t === 'prompt';
    }) as BgToAutoSaveMessage[];
    assert.deepEqual(msgsAfterLate.map((m) => m.t), ['decision', 'prompt']);

    // Clicking Save/Update still updates the item once, posts saved:updated, and cleans up.
    p.emit({ t: 'choice', attemptId: 'att-late', choice: 'save' });
    await waitFor(() => hasSaved(p.sent, 'att-late'), 'att-late saved');
    assert.equal(saveCalls.length, 1);
    assert.equal(saveCalls[0]?.kind, 'update');
    assert.deepEqual(p.sent.at(-1), { t: 'saved', attemptId: 'att-late', outcome: 'updated' });
    assert.equal(mock.session.has(SESSION_AUTOSAVE_PENDING), false);

    // 2. TTL expiry still wipes an already-prompted entry.
    nowMs += 10_000;
    p.emit({
      t: 'attempt',
      attemptId: 'att-ttl',
      docId: 'doc-late',
      origin: 'https://app.example.test',
      url: 'https://app.example.test/login',
      actionHint: 'login',
      isSpa: true,
      username: 'mira@example.test',
      password: 'UpdatedPassword-2!',
    });
    await waitFor(() => hasPendingEntry(mock.session, 'att-ttl'), 'att-ttl pending entry');
    p.emit({
      t: 'observe',
      attemptId: 'att-ttl',
      docId: 'doc-late',
      url: 'https://app.example.test/dashboard',
      passwordGone: true,
      hasErrorIndicator: false,
      hasOtpChallenge: false,
      urlChanged: true,
      passwordCleared: false,
    });
    await waitFor(() => hasPrompt(p.sent, 'att-ttl'), 'att-ttl prompt');
    nowMs += 120_000;
    assert.equal(await handler.sweepExpired(), 1);
    assert.equal(mock.session.has(SESSION_AUTOSAVE_PENDING), false);
    const getsBeforeTtlChoice = mock.getSessionGetCalls();
    p.emit({ t: 'choice', attemptId: 'att-ttl', choice: 'save' });
    await waitFor(() => mock.getSessionGetCalls() > getsBeforeTtlChoice, 'att-ttl choice processed');
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(saveCalls.length, 1);

    // 3. Lock still wipes an already-prompted entry.
    nowMs += 10_000;
    p.emit({
      t: 'attempt',
      attemptId: 'att-lock',
      docId: 'doc-late',
      origin: 'https://app.example.test',
      url: 'https://app.example.test/login',
      actionHint: 'login',
      isSpa: true,
      username: 'mira@example.test',
      password: 'UpdatedPassword-3!',
    });
    await waitFor(() => hasPendingEntry(mock.session, 'att-lock'), 'att-lock pending entry');
    p.emit({
      t: 'observe',
      attemptId: 'att-lock',
      docId: 'doc-late',
      url: 'https://app.example.test/dashboard',
      passwordGone: true,
      hasErrorIndicator: false,
      hasOtpChallenge: false,
      urlChanged: true,
      passwordCleared: false,
    });
    await waitFor(() => hasPrompt(p.sent, 'att-lock'), 'att-lock prompt');
    unlocked = false;
    await handler.notifyStateChanged();
    unlocked = true;
    assert.equal(mock.session.has(SESSION_AUTOSAVE_PENDING), false);
    const getsBeforeLockChoice = mock.getSessionGetCalls();
    p.emit({ t: 'choice', attemptId: 'att-lock', choice: 'save' });
    await waitFor(() => mock.getSessionGetCalls() > getsBeforeLockChoice, 'att-lock choice processed');
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(saveCalls.length, 1);

    // 4. Held classic-navigation prompt is not wiped by a late hello on the new document.
    nowMs += 10_000;
    p.emit({
      t: 'attempt',
      attemptId: 'att-hello',
      docId: 'doc-late',
      origin: 'https://app.example.test',
      url: 'https://app.example.test/login',
      actionHint: 'login',
      isSpa: false,
      username: 'mira@example.test',
      password: 'UpdatedPassword-4!',
    });
    await waitFor(() => hasPendingEntry(mock.session, 'att-hello'), 'att-hello pending entry');
    p.port.disconnect();
    const targetCallsBeforeHello = targetCandidateCalls;
    for (const cb of tabUpdatedListeners) {
      cb(1, { url: 'https://app.example.test/dashboard' }, { id: 1, url: 'https://app.example.test/dashboard', active: true });
    }
    await waitFor(
      () => targetCandidateCalls > targetCallsBeforeHello,
      'att-hello tabUpdated prompt staging',
    );
    await new Promise((resolve) => setImmediate(resolve));
    const p2 = makeFakePort(AUTOSAVE_PORT, {
      id: 'nk-ext-id',
      frameId: 0,
      url: 'https://app.example.test/login',
      origin: 'https://app.example.test',
      tab: { id: 1, url: 'https://app.example.test/login', active: true },
    });
    handler.handleAutoSavePort(p2.port);
    p2.emit({
      t: 'hello',
      docId: 'doc-hello',
      origin: 'https://app.example.test',
      url: 'https://app.example.test/login',
      hasVisiblePassword: true,
      hasOtpChallenge: false,
    });
    await waitFor(
      () => countStates(p2.sent) === 1 && hasPrompt(p2.sent, 'att-hello'),
      'att-hello prompt delivered on p2 hello',
    );
    const p2Events = p2.sent.filter((m) => {
      const t = (m as BgToAutoSaveMessage).t;
      return t === 'decision' || t === 'prompt';
    }) as BgToAutoSaveMessage[];
    assert.deepEqual(p2Events.map((m) => m.t), ['prompt']);
    assert.deepEqual(p2Events[0], {
      t: 'prompt',
      attemptId: 'att-hello',
      kind: 'update',
      host: 'app.example.test',
    });
  });
});

describe('saver autoSaveCreate/autoSaveUpdate integration', () => {
  it('refuses to clobber an existing NEW_LOGIN draft and surfaces saved/conflict/unsure outcomes', async () => {
    const userKey: UnwrappedUserKey = { version: 1, rawKey: randomBytes(64) };
    const mock = makeMockExt();
    const session: SaveSession = {
      userKey,
      accessToken: 'tok',
      account: {
        serverUrl: 'https://vault.example.test',
        email: 'mira@example.test',
        deviceId: 'dev-1',
        kdf: { kdf: 0, iterations: 600_000 },
        wrappedUserKey: 'wrapped',
        encryptedRefreshToken: null,
      },
      stamp: '1:1',
      epoch: 1,
    };
    const itemId = 'item-1';
    const enc = (t: string) => encryptV1(utf8ToBytes(t), userKey.rawKey);
    const serverItem = {
      id: itemId,
      type: 1,
      organizationId: null,
      folderId: null,
      reprompt: 0,
      revisionDate: '2026-12-31T00:00:00.000Z',
      name: await enc('Example'),
      login: { username: await enc('mira'), password: await enc('old'), uris: [] },
    } as unknown as RawCipher;

    let fetchMode: 'conflict' | 'unsure' | 'ok' = 'conflict';
    const jsonResp = (body: unknown, status = 200) =>
      new Response(JSON.stringify(body), {
        status,
        headers: { 'content-type': 'application/json' },
      });
    const fakeFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.includes('/accounts/profile')) {
        return jsonResp({ id: 'u-1', key: 'wrapped', securityStamp: 's' });
      }
      if (url.includes(`/ciphers/${itemId}`) && (!init?.method || init.method === 'GET')) {
        return jsonResp({
          ...serverItem,
          revisionDate:
            fetchMode === 'conflict'
              ? '2026-12-31T01:00:00.000Z'
              : (serverItem as { revisionDate?: string }).revisionDate,
        });
      }
      if (fetchMode === 'unsure') {
        throw new Error('network down');
      }
      if (fetchMode === 'ok') {
        const parsed = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
        return jsonResp({ ...serverItem, ...parsed, revisionDate: '2026-12-31T02:00:00.000Z' });
      }
      return jsonResp({ ...serverItem, revisionDate: '2026-12-31T02:00:00.000Z' });
    };

    const saver = createSaver<SaveSession>({
      ext: mock.ext,
      fetch: fakeFetch,
      now: () => 10_000,
      openSession: async () => session,
      isOpen: () => true,
      queue: (fn) => fn(),
      inSession: (_s, fn) => fn(),
      renew: async () => session,
      cachedItem: async (id) =>
        id === itemId ? { ok: true, item: serverItem } : { ok: false, reason: 'not_found', error: 'nf' },
      storeItem: async () => 'ok',
      hasPasswordAllowance: () => false,
      verifyPassword: async () => ({ ok: false, reason: 'wrong_password', error: 'wp' }),
      syncBlock: async () => null,
      generate: async () => ({ ok: false, reason: 'core_failed', error: 'no' }),
      notify: () => {},
    });

    // Seed an existing popup NEW_LOGIN draft -> autoSaveCreate refuses with draft_exists.
    const box = await sealForDevice(
      'notchkey:save-draft:v1:new',
      JSON.stringify({ start: 1, base: null, changes: { name: 'Typing' }, seen: null }),
      userKey,
      session.account,
    );
    mock.session.set('saveDrafts', { new: { deviceId: 'dev-1', rev: 1, box } });
    assert.deepEqual(await saver.autoSaveCreate({ name: 'auto', password: 'pw' }), {
      kind: 'notSaved',
      reason: 'draft_exists',
      error: 'There is another new login that isn’t saved yet.',
    });

    // Conflict (server revisionDate moved) -> returns changed without overwriting.
    const conflict = await saver.autoSaveUpdate(itemId, '2026-12-31T00:00:00.000Z', { password: 'new-pw' });
    assert.equal(conflict.kind, 'changed', JSON.stringify(conflict));
    // Unsure (network failure after send) -> returns unsure without auto-resending.
    mock.session.delete('saveDrafts');
    fetchMode = 'unsure';
    const unsure = await saver.autoSaveUpdate(itemId, '2026-12-31T00:00:00.000Z', { password: 'new-pw' });
    assert.equal(unsure.kind, 'unsure', JSON.stringify(unsure));
  });
});

describe('sign-out cleanup and unlockWithPin tab notifications', () => {
  it('clears both saveNever and inlinePaused on signOut and notifies inline/autoSave on unlockWithPin', async () => {
    const email = 'mira@example.test';
    const masterPw = 'correct-horse-battery-staple';
    const kdf = { kdf: 0 as const, iterations: 600_000 };
    const master = await deriveMasterKey(masterPw, email, kdf);
    const key = randomBytes(64);
    const wrapped = await encryptV1(key, await stretchMasterKey(master));
    const pwHash = await hashMasterPassword(master, masterPw);
    const deviceId = 'dev-pin-1';
    const serverUrl = 'https://vault.example.test';
    const pinWrap = await wrapUserKeyWithPin({
      pin: '123456',
      userKey: { version: 1, rawKey: key },
      binding: { serverUrl, email, deviceId, wrappedUserKey: wrapped },
      lockMode: 'persistent',
      now: 1000,
    });

    const encryptedRefreshToken = await encryptRefreshToken(
      'refresh-tok-1',
      { version: 1, rawKey: key },
      { serverUrl, email, deviceId },
    );

    const mock = makeMockExt(
      { 1: 'https://app.example.test/login' },
      {
        [LOCAL_ACCOUNT]: {
          serverUrl,
          email,
          deviceId,
          kdf,
          wrappedUserKey: wrapped,
          encryptedRefreshToken,
        },
        [LOCAL_SYNC_CACHE]: { syncedAt: 1000, ciphers: [], profile: {} },
        [LOCAL_PIN_WRAP]: pinWrap,
        [LOCAL_PIN_META]: { configured: true, lockMode: 'persistent', updatedAt: 1000 },
        [LOCAL_INLINE_SETTINGS]: { enabled: true, honorBwIgnore: false },
        [LOCAL_INLINE_PAUSED]: ['paused.example.test'],
        [LOCAL_SAVE_NEVER]: ['never.example.test'],
      },
    );
    assert.ok(pwHash);

    const fakeFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.includes('/identity/connect/token')) {
        return new Response(
          JSON.stringify({ access_token: 'access-tok-1', refresh_token: 'refresh-tok-2', expires_in: 3600 }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({ ciphers: [], profile: {} }), { status: 200 });
    };

    const ctrl = createBackgroundController(mock.ext, fakeFetch, {
      coreAssetLoader: async () => assets,
      now: () => 2000,
    });

    const inlinePort = makeFakePort(INLINE_PORT, {
      id: 'nk-ext-id',
      frameId: 0,
      url: 'https://app.example.test/login',
      origin: 'https://app.example.test',
      tab: { id: 1, url: 'https://app.example.test/login', active: true },
    });
    const autoSavePort = makeFakePort(AUTOSAVE_PORT, {
      id: 'nk-ext-id',
      frameId: 0,
      url: 'https://app.example.test/login',
      origin: 'https://app.example.test',
      tab: { id: 1, url: 'https://app.example.test/login', active: true },
    });
    ctrl.handleInlinePort(inlinePort.port);
    ctrl.handleAutoSavePort(autoSavePort.port);
    inlinePort.emit({ t: 'hello', docId: 'i-1', origin: 'https://app.example.test' });
    autoSavePort.emit({
      t: 'hello',
      docId: 'a-1',
      origin: 'https://app.example.test',
      url: 'https://app.example.test/login',
      hasVisiblePassword: true,
      hasOtpChallenge: false,
    });
    await waitFor(
      () => countStates(inlinePort.sent) === 1 && countStates(autoSavePort.sent) === 1,
      'initial inline and autoSave hello states',
    );

    const unlocked = await ctrl.handleMessage({ type: 'unlockWithPin', pin: '123456' });
    assert.equal(unlocked.ok, true, JSON.stringify(unlocked));
    await waitFor(
      () =>
        inlinePort.sent.some((m) => (m as { t: string; locked?: boolean }).t === 'state' && (m as { locked?: boolean }).locked === false) &&
        autoSavePort.sent.some((m) => (m as { t: string; locked?: boolean }).t === 'state' && (m as { locked?: boolean }).locked === false),
      'inline and autoSave unlocked state notifications',
    );
    assert.equal(
      inlinePort.sent.some((m) => (m as { t: string; locked?: boolean }).t === 'state' && (m as { locked?: boolean }).locked === false),
      true,
    );
    assert.equal(
      autoSavePort.sent.some((m) => (m as { t: string; locked?: boolean }).t === 'state' && (m as { locked?: boolean }).locked === false),
      true,
    );

    const out = await ctrl.handleMessage({ type: 'signOut' });
    assert.equal(out.ok, true);
    assert.equal(mock.local.has(LOCAL_INLINE_PAUSED), false);
    assert.equal(mock.local.has(LOCAL_SAVE_NEVER), false);
    assert.ok(bytesToBase64(key).length > 0);
  });

  it('maps reprompt_required save result to a clear non-silent autosave outcome and message', async () => {
    const { mapSaveResultToOutcome } = await import('../src/background/autosave.js');
    const { savedOutcomeMessage } = await import('../src/content/autosave.js');
    const outcome = mapSaveResultToOutcome('update', {
      kind: 'notSaved',
      reason: 'reprompt_required',
      error: 'Enter your master password.',
    });
    assert.equal(outcome, 'reprompt_required');
    assert.equal(
      savedOutcomeMessage(outcome),
      'Master password required — update this login in notchkey.',
    );
  });
});
