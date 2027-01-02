import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createBackgroundController } from '../src/background/controller.js';
import { clearLocalFallback } from '../src/popup/reset-fallback.js';
import { deriveMasterKey, stretchMasterKey, hashMasterPassword } from '../src/crypto/kdf.js';
import { encryptV1 } from '../src/crypto/enc-v1.js';
import { utf8ToBytes } from '../src/crypto/bytes.js';
import type { WebExtApi } from '../src/platform/ext.js';
import type { BgResponse } from '../src/types/messages.js';
import type { KdfParams } from '../src/types/vault.js';

interface HookCtrl {
  onLocalSet?: (items: Record<string, unknown>) => Promise<void> | void;
  onLocalGet?: (keys: string | string[] | null | undefined) => Promise<void> | void;
  /** Return 'ignored' to act like Firefox on a full disk: no error, and nothing removed. */
  onLocalRemove?: (keys: string | string[]) => Promise<void> | void | 'ignored';
  onLocalClear?: () => Promise<void> | void;
  onSessionClear?: () => Promise<void> | void;
  onSessionSet?: (items: Record<string, unknown>) => Promise<void> | void;
}

function createMockExt(hooks: HookCtrl = {}) {
  const localData = new Map<string, unknown>();
  const sessionData = new Map<string, unknown>();
  const alarms = new Map<string, number>();

  const api: WebExtApi = {
    storage: {
      local: {
        async get(keys?: string | string[] | null) {
          await hooks.onLocalGet?.(keys);
          const out: Record<string, unknown> = {};
          if (!keys) {
            for (const [k, v] of localData) out[k] = structuredClone(v);
            return out;
          }
          const list = Array.isArray(keys) ? keys : [keys];
          for (const k of list) {
            if (localData.has(k)) out[k] = structuredClone(localData.get(k));
          }
          return out;
        },
        async set(items: Record<string, unknown>) {
          await hooks.onLocalSet?.(items);
          for (const [k, v] of Object.entries(items)) localData.set(k, structuredClone(v));
        },
        async remove(keys: string | string[]) {
          if ((await hooks.onLocalRemove?.(keys)) === 'ignored') return;
          const list = Array.isArray(keys) ? keys : [keys];
          for (const k of list) localData.delete(k);
        },
        async clear() {
          await hooks.onLocalClear?.();
          localData.clear();
        },
      },
      session: {
        async get(keys?: string | string[] | null) {
          const out: Record<string, unknown> = {};
          if (!keys) {
            for (const [k, v] of sessionData) out[k] = structuredClone(v);
            return out;
          }
          const list = Array.isArray(keys) ? keys : [keys];
          for (const k of list) {
            if (sessionData.has(k)) out[k] = structuredClone(sessionData.get(k));
          }
          return out;
        },
        async set(items: Record<string, unknown>) {
          await hooks.onSessionSet?.(items);
          for (const [k, v] of Object.entries(items)) sessionData.set(k, structuredClone(v));
        },
        async remove(keys: string | string[]) {
          const list = Array.isArray(keys) ? keys : [keys];
          for (const k of list) sessionData.delete(k);
        },
        async clear() {
          await hooks.onSessionClear?.();
          sessionData.clear();
        },
        async setAccessLevel() {},
      },
    },
    alarms: {
      async create(name, info) {
        if (info.when) alarms.set(name, info.when);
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
    },
    runtime: {
      id: 'test-ext',
      getURL: (p: string) => `chrome-extension://test-ext/${p}`,
      sendMessage: async () => undefined as never,
      onMessage: { addListener() {} },
    },
  };

  return { api, localData, sessionData, alarms, hooks };
}

async function makeFixture(
  pw = 'Master-Pass-123!',
  email = 'alice@example.test',
  kdfOrIterations: number | KdfParams = 600000,
) {
  const kdf: KdfParams =
    typeof kdfOrIterations === 'number' ? { kdf: 0, iterations: kdfOrIterations } : kdfOrIterations;
  const mk = await deriveMasterKey(pw, email, kdf);
  const stretched = await stretchMasterKey(mk);
  const loginHash = await hashMasterPassword(mk, pw);
  const userKey = new Uint8Array(64).fill(0x31);
  const wrappedUserKey = await encryptV1(userKey, stretched);
  const cipherName = await encryptV1(utf8ToBytes('Bank'), userKey);
  return { email, pw, kdf, mk, stretched, loginHash, userKey, wrappedUserKey, cipherName };
}

function makeServerFetch(
  fx: Awaited<ReturnType<typeof makeFixture>>,
  opts: {
    onSync?: () => Promise<Response> | Response;
    onToken?: (body: URLSearchParams) => Promise<Response> | Response;
    onPrelogin?: () => Promise<Response> | Response;
  } = {},
): typeof fetch {
  return async (input, init) => {
    const url = String(input);
    if (url.endsWith('/prelogin/password')) {
      if (opts.onPrelogin) return opts.onPrelogin();
      const body =
        fx.kdf.kdf === 1
          ? {
              kdf: 1,
              kdfIterations: fx.kdf.iterations,
              kdfMemory: fx.kdf.memory,
              kdfParallelism: fx.kdf.parallelism,
            }
          : { kdf: 0, kdfIterations: fx.kdf.iterations };
      return new Response(JSON.stringify(body), {
        headers: { 'Content-Type': 'application/json' },
      });
    }
    if (url.endsWith('/connect/token')) {
      const form = new URLSearchParams(String(init?.body ?? ''));
      if (opts.onToken) return opts.onToken(form);
      if (form.get('grant_type') === 'refresh_token') {
        return new Response(
          JSON.stringify({ access_token: 'acc-2', refresh_token: 'ref-2' }),
          { headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(
        JSON.stringify({
          access_token: 'acc-1',
          refresh_token: 'ref-1',
          Key: fx.wrappedUserKey,
        }),
        { headers: { 'Content-Type': 'application/json' } },
      );
    }
    if (opts.onSync) return opts.onSync();
    return new Response(
      JSON.stringify({
        profile: { key: fx.wrappedUserKey },
        ciphers: [{ id: 'c1', type: 1, name: fx.cipherName }],
      }),
      { headers: { 'Content-Type': 'application/json' } },
    );
  };
}

describe('R3: encrypted purpose-bound refresh token on disk & migration', () => {
  it('R3: stores refreshToken encrypted on disk (never plaintext) and decrypts for refresh', async () => {
    const fx = await makeFixture();
    let seenRefreshToken = '';
    let syncCalls = 0;
    const fetchImpl = makeServerFetch(fx, {
      onSync: () => {
        syncCalls++;
        if (syncCalls === 1) return new Response('{}', { status: 401, headers: { 'Content-Type': 'application/json' } });
        return new Response(JSON.stringify({ profile: { key: fx.wrappedUserKey }, ciphers: [] }), {
          headers: { 'Content-Type': 'application/json' },
        });
      },
      onToken: (form) => {
        if (form.get('grant_type') === 'refresh_token') {
          seenRefreshToken = form.get('refresh_token') || '';
          return new Response(
            JSON.stringify({ access_token: 'acc-2', refresh_token: 'tok-2' }),
            { headers: { 'Content-Type': 'application/json' } },
          );
        }
        return new Response(
          JSON.stringify({ access_token: 'acc-1', refresh_token: 'tok-1', Key: fx.wrappedUserKey }),
          { headers: { 'Content-Type': 'application/json' } },
        );
      },
    });

    const mock = createMockExt();
    const ctrl = createBackgroundController(mock.api, fetchImpl);
    const res = await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '12h',
    });
    assert.equal(res.ok, true);

    const localStr = JSON.stringify(Object.fromEntries(mock.localData));
    assert.equal(localStr.includes('tok-1'), false, 'refreshToken must not be plaintext on disk');
    const acct = mock.localData.get('account') as Record<string, unknown>;
    assert.equal('refreshToken' in acct, false, 'plaintext refreshToken field must not exist');
    assert.equal(typeof acct.encryptedRefreshToken, 'string');

    // Sync triggers 401 -> decrypts encryptedRefreshToken -> sends real token -> rotates encrypted token
    const syncRes = await ctrl.handleMessage({ type: 'sync' });
    assert.equal(syncRes.ok, true);
    assert.equal(seenRefreshToken, 'tok-1');
    const localAfter = JSON.stringify(Object.fromEntries(mock.localData));
    assert.equal(localAfter.includes('tok-2'), false, 'rotated refreshToken must be encrypted on disk');
  });

  it('R3: drops legacy plaintext refreshToken from disk when locked and migrates when unlocked', async () => {
    const fx = await makeFixture();
    const mock = createMockExt();
    mock.localData.set('account', {
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      kdf: fx.kdf,
      wrappedUserKey: fx.wrappedUserKey,
      deviceId: 'dev-1',
      refreshToken: 'tok-old',
    });

    const ctrl = createBackgroundController(mock.api, makeServerFetch(fx));
    await ctrl.handleMessage({ type: 'getState' });
    const acct = mock.localData.get('account') as Record<string, unknown>;
    assert.equal('refreshToken' in acct, false, 'legacy plaintext refreshToken must be dropped when locked');
  });
});

describe('R2: deterministic paused-step races & crash recovery', () => {
  it('R2: lock landing while sync is in flight must not be undone by syncCache write', async () => {
    const fx = await makeFixture();
    let releaseSync!: () => void;
    let syncStarted!: () => void;
    const syncStartedP = new Promise<void>((r) => (syncStarted = r));
    const releaseSyncP = new Promise<void>((r) => (releaseSync = r));
    const mock = createMockExt();
    const ctrl = createBackgroundController(
      mock.api,
      makeServerFetch(fx, {
        onSync: async () => {
          syncStarted();
          await releaseSyncP;
          return new Response(
            JSON.stringify({ profile: { key: fx.wrappedUserKey }, ciphers: [{ id: 'c1', type: 1, name: fx.cipherName }] }),
            { headers: { 'Content-Type': 'application/json' } },
          );
        },
      }),
    );
    await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '12h',
    });

    const syncP = ctrl.handleMessage({ type: 'sync' });
    await syncStartedP;
    // Lock must complete immediately without waiting for slow sync!
    await ctrl.handleMessage({ type: 'lock' });
    releaseSync();
    await syncP;

    assert.equal(mock.sessionData.has('userKeyB64'), false, 'vault must stay locked');
    assert.equal(mock.localData.has('syncCache'), false, 'stale sync must not write syncCache after lock');
  });

  it('R2: setStayDuration paused while lock lands must not resurrect unlocked session', async () => {
    const fx = await makeFixture();
    const mock = createMockExt();
    const ctrl = createBackgroundController(mock.api, makeServerFetch(fx));
    await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '12h',
    });

    // Pause inside storage.local.get when setStayDuration reads local state, then fire lock!
    let arm = true;
    let entered!: () => void;
    let resume!: () => void;
    const enteredP = new Promise<void>((r) => (entered = r));
    const resumeP = new Promise<void>((r) => (resume = r));

    mock.hooks.onLocalGet = async (keys) => {
      if (arm && Array.isArray(keys) && keys.includes('account')) {
        arm = false;
        entered();
        await resumeP;
      }
    };

    const stayP = ctrl.handleMessage({ type: 'setStayDuration', stayDuration: '7d' });
    await enteredP;
    const lockP = ctrl.handleMessage({ type: 'lock' });
    resume();
    await Promise.all([stayP, lockP]);

    assert.equal(mock.sessionData.has('userKeyB64'), false, 'setStayDuration must not resurrect locked session');
    const st = await ctrl.handleMessage({ type: 'getState' });
    assert.equal(st.ok && st.state.screen, 'locked');
  });

  it('R2: unlock paused mid-network while lock/signOut lands must not re-unlock the vault', async () => {
    const fx = await makeFixture();
    let releasePrelogin!: () => void;
    let preloginHit!: () => void;
    const preloginHitP = new Promise<void>((r) => (preloginHit = r));
    const releasePreloginP = new Promise<void>((r) => (releasePrelogin = r));
    let pausePrelogin = false;

    const mock = createMockExt();
    const ctrl = createBackgroundController(
      mock.api,
      makeServerFetch(fx, {
        onPrelogin: async () => {
          if (pausePrelogin) {
            pausePrelogin = false;
            preloginHit();
            await releasePreloginP;
          }
          return new Response(JSON.stringify({ kdf: fx.kdf.kdf, kdfIterations: fx.kdf.iterations }), {
            headers: { 'Content-Type': 'application/json' },
          });
        },
      }),
    );
    await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '12h',
    });
    // Force session_ended so unlock hits prelogin+token on server
    await ctrl.handleMessage({ type: 'lock' });
    mock.localData.set('lockReason', { kind: 'session_ended', at: Date.now() });

    pausePrelogin = true;
    const unlockP = ctrl.handleMessage({
      type: 'unlock',
      masterPassword: fx.pw,
      stayDuration: '12h',
    });
    await preloginHitP;
    // User clicks Lock while unlock is in flight!
    await ctrl.handleMessage({ type: 'lock' });
    releasePrelogin();
    await unlockP;

    assert.equal(mock.sessionData.has('userKeyB64'), false, 'stale unlock must not re-unlock after lock');
  });

  it('R2: connect paused mid-network while signOut lands must not write account or unlock', async () => {
    const fx = await makeFixture();
    let releaseToken!: () => void;
    let tokenHit!: () => void;
    const tokenHitP = new Promise<void>((r) => (tokenHit = r));
    const releaseTokenP = new Promise<void>((r) => (releaseToken = r));

    const mock = createMockExt();
    const ctrl = createBackgroundController(
      mock.api,
      makeServerFetch(fx, {
        onToken: async () => {
          tokenHit();
          await releaseTokenP;
          return new Response(
            JSON.stringify({ access_token: 'acc-1', refresh_token: 'ref-1', Key: fx.wrappedUserKey }),
            { headers: { 'Content-Type': 'application/json' } },
          );
        },
      }),
    );

    const connectP = ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '12h',
    });
    await tokenHitP;
    await ctrl.handleMessage({ type: 'signOut' });
    releaseToken();
    await connectP;

    assert.equal(mock.localData.has('account'), false, 'stale connect must not save account after signOut');
    assert.equal(mock.sessionData.has('userKeyB64'), false);
  });

  it('R2: token rotated while lock lands is saved so next unlock does not falsely hit session_ended', async () => {
    const fx = await makeFixture();
    let activeRefreshToken = 'ref-1';
    let releaseRefresh!: () => void;
    let refreshStarted!: () => void;
    const refreshStartedP = new Promise<void>((r) => (refreshStarted = r));
    const releaseRefreshP = new Promise<void>((r) => (releaseRefresh = r));
    let firstSync = true;

    const fetchImpl = makeServerFetch(fx, {
      onSync: () => {
        if (firstSync) {
          firstSync = false;
          return new Response('{}', { status: 401, headers: { 'Content-Type': 'application/json' } });
        }
        return new Response(
          JSON.stringify({ profile: { key: fx.wrappedUserKey }, ciphers: [{ id: 'c1', type: 1, name: fx.cipherName }] }),
          { headers: { 'Content-Type': 'application/json' } },
        );
      },
      onToken: async (form) => {
        if (form.get('grant_type') === 'refresh_token') {
          const sent = form.get('refresh_token');
          if (sent !== activeRefreshToken) {
            return new Response(JSON.stringify({ error: 'invalid_grant' }), {
              status: 400,
              headers: { 'Content-Type': 'application/json' },
            });
          }
          // Server rotates refresh token immediately!
          activeRefreshToken = 'ref-2';
          if (sent === 'ref-1') {
            refreshStarted();
            await releaseRefreshP;
          }
          return new Response(
            JSON.stringify({ access_token: 'acc-2', refresh_token: 'ref-2' }),
            { headers: { 'Content-Type': 'application/json' } },
          );
        }
        return new Response(
          JSON.stringify({ access_token: 'acc-1', refresh_token: 'ref-1', Key: fx.wrappedUserKey }),
          { headers: { 'Content-Type': 'application/json' } },
        );
      },
    });

    const mock = createMockExt();
    const ctrl = createBackgroundController(mock.api, fetchImpl);
    await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '12h',
    });

    const syncP = ctrl.handleMessage({ type: 'sync' });
    await refreshStartedP;
    // User locks while refresh_token is in flight!
    await ctrl.handleMessage({ type: 'lock' });
    releaseRefresh();
    await syncP;

    // Must remain locked right now
    assert.equal(mock.sessionData.has('userKeyB64'), false);

    // Next unlock must use rotated ref-2 and succeed without false session_ended!
    const unlockRes = await ctrl.handleMessage({
      type: 'unlock',
      masterPassword: fx.pw,
      stayDuration: '12h',
    });
    assert.equal(unlockRes.ok, true, `Expected unlock to succeed with rotated token, got: ${JSON.stringify(unlockRes)}`);
    if (unlockRes.ok) {
      assert.equal(unlockRes.state.screen, 'unlocked');
    }
  });

  it('R2: background dying mid-lock or mid-signOut leaves vault safely locked or signed out on restart', async () => {
    const fx = await makeFixture();
    // 1) Crash right after session.clear() during lock
    {
      const mock = createMockExt();
      const ctrl1 = createBackgroundController(mock.api, makeServerFetch(fx));
      await ctrl1.handleMessage({
        type: 'connect',
        serverUrl: 'https://vault.example.test',
        email: fx.email,
        masterPassword: fx.pw,
        stayDuration: '12h',
      });
      mock.hooks.onLocalSet = () => {
        throw new Error('BG_KILLED');
      };
      await ctrl1.handleMessage({ type: 'lock' });

      // Fresh controller simulates background restart
      mock.hooks.onLocalSet = undefined;
      const ctrl2 = createBackgroundController(mock.api, makeServerFetch(fx));
      const st = await ctrl2.handleMessage({ type: 'getState' });
      assert.equal(st.ok && st.state.screen, 'locked', 'must remain locked after crash mid-lock');
    }

    // 2) Crash right after tombstone set, before local.remove() during signOut
    {
      const mock = createMockExt();
      const ctrl1 = createBackgroundController(mock.api, makeServerFetch(fx));
      await ctrl1.handleMessage({
        type: 'connect',
        serverUrl: 'https://vault.example.test',
        email: fx.email,
        masterPassword: fx.pw,
        stayDuration: '12h',
      });
      mock.hooks.onLocalRemove = mock.hooks.onLocalClear = () => {
        throw new Error('BG_KILLED');
      };
      assert.equal((await ctrl1.handleMessage({ type: 'signOut' })).ok, false);

      // Fresh controller finishes signOut cleanup automatically
      mock.hooks.onLocalRemove = mock.hooks.onLocalClear = undefined;
      const ctrl2 = createBackgroundController(mock.api, makeServerFetch(fx));
      const st = await ctrl2.handleMessage({ type: 'getState' });
      assert.equal(st.ok && st.state.screen, 'setup', 'must finish signOut cleanup on restart');
      assert.equal(mock.localData.has('account'), false);
    }
  });
});

describe('D12: master password changed elsewhere', () => {
  it('D12: unlocks with new password from server, updates stored key, and rejects old password', async () => {
    const oldFx = await makeFixture('Old-Master-Pass!');
    const newFx = await makeFixture('New-Master-Pass!', oldFx.email, 650000);
    let currentFx = oldFx;
    let tokenAttempts = 0;

    const fetchImpl: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.endsWith('/prelogin/password')) {
        return new Response(
          JSON.stringify({ kdf: currentFx.kdf.kdf, kdfIterations: currentFx.kdf.iterations }),
          { headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith('/connect/token')) {
        tokenAttempts++;
        const form = new URLSearchParams(String(init?.body ?? ''));
        if (form.get('grant_type') === 'password') {
          if (form.get('password') !== currentFx.loginHash) {
            return new Response(
              JSON.stringify({ error: 'invalid_grant', error_description: 'Invalid username or password' }),
              { status: 400, headers: { 'Content-Type': 'application/json' } },
            );
          }
          return new Response(
            JSON.stringify({
              access_token: 'acc-new',
              refresh_token: 'ref-new',
              Key: currentFx.wrappedUserKey,
            }),
            { headers: { 'Content-Type': 'application/json' } },
          );
        }
      }
      return new Response(
        JSON.stringify({ profile: { key: currentFx.wrappedUserKey }, ciphers: [] }),
        { headers: { 'Content-Type': 'application/json' } },
      );
    };

    const mock = createMockExt();
    const ctrl = createBackgroundController(mock.api, fetchImpl);
    await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: oldFx.email,
      masterPassword: oldFx.pw,
      stayDuration: '12h',
    });
    await ctrl.handleMessage({ type: 'lock' });

    // Password changed on server to newFx!
    currentFx = newFx;
    tokenAttempts = 0;

    // Wrong typo makes at most 1 server attempt
    const typoRes = await ctrl.handleMessage({
      type: 'unlock',
      masterPassword: 'Wrong-Typo-Password',
      stayDuration: '12h',
    });
    assert.equal(typoRes.ok, false);
    assert.equal(tokenAttempts, 1, 'typo must make at most 1 server attempt');

    // New password succeeds via server fallback and updates stored wrapped key + KDF!
    tokenAttempts = 0;
    const okRes = await ctrl.handleMessage({
      type: 'unlock',
      masterPassword: newFx.pw,
      stayDuration: '12h',
    });
    assert.equal(okRes.ok, true, `Expected unlock with changed password to succeed: ${JSON.stringify(okRes)}`);
    assert.equal(tokenAttempts, 1);

    // Lock again -> old password must now fail!
    await ctrl.handleMessage({ type: 'lock' });
    const oldRes = await ctrl.handleMessage({
      type: 'unlock',
      masterPassword: oldFx.pw,
      stayDuration: '12h',
    });
    assert.equal(oldRes.ok, false, 'old password must stop working after server confirms change');
  });

  it('D12: offline wrong password mentions that a password changed elsewhere needs a connection', async () => {
    const fx = await makeFixture();
    let offline = false;
    const baseFetch = makeServerFetch(fx);
    const fetchImpl: typeof fetch = async (input, init) => {
      if (offline) throw new TypeError('Failed to fetch');
      return baseFetch(input, init);
    };

    const mock = createMockExt();
    const ctrl = createBackgroundController(mock.api, fetchImpl);
    await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '12h',
    });
    await ctrl.handleMessage({ type: 'lock' });

    offline = true;
    const res = await ctrl.handleMessage({
      type: 'unlock',
      masterPassword: 'Different-Password!',
      stayDuration: '12h',
    });
    assert.equal(res.ok, false);
    if (!res.ok) {
      assert.match(res.error, /connection|online|server/i);
    }
  });
});

describe('R6: weaker password protection at first setup', () => {
  it('R6: stops weak PBKDF2 before sending password hash, allows exact confirmation, and stops again if server changes KDF', async () => {
    const fx = await makeFixture('Master-Pass-123!', 'weak@example.test', {
      kdf: 0,
      iterations: 100000,
    });
    let serverKdf: KdfParams = { kdf: 0, iterations: 100000 };
    let tokenCalls = 0;

    const fetchImpl = makeServerFetch(fx, {
      onPrelogin: () =>
        new Response(JSON.stringify({ kdf: serverKdf.kdf, kdfIterations: serverKdf.iterations }), {
          headers: { 'Content-Type': 'application/json' },
        }),
      onToken: () => {
        tokenCalls++;
        return new Response(
          JSON.stringify({ access_token: 'acc-1', refresh_token: 'tok-1', Key: fx.wrappedUserKey }),
          { headers: { 'Content-Type': 'application/json' } },
        );
      },
    });

    const mock = createMockExt();
    const ctrl = createBackgroundController(mock.api, fetchImpl);

    // 1. First setup pauses before /connect/token
    const first = await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '12h',
    });
    assert.equal(first.ok, false);
    assert.equal(tokenCalls, 0, 'must not send password hash before confirmation');
    if (!first.ok) {
      assert.equal(first.errorCode, 'weak_kdf');
      assert.deepEqual(first.weakKdf, { kdf: 0, iterations: 100000 });
    }

    // 2. If server changes its prelogin answer after user confirmed, stop again!
    serverKdf = { kdf: 0, iterations: 50000 };
    const changed = await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '12h',
      acceptedWeakKdf: { kdf: 0, iterations: 100000 },
    });
    assert.equal(changed.ok, false);
    assert.equal(tokenCalls, 0, 'must not send password hash when server KDF changed');
    if (!changed.ok) {
      assert.equal(changed.errorCode, 'weak_kdf');
      assert.deepEqual(changed.weakKdf, { kdf: 0, iterations: 50000 });
    }

    // 3. Exact confirmed settings proceed and unlock
    serverKdf = { kdf: 0, iterations: 100000 };
    const confirmed = await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '12h',
      acceptedWeakKdf: { kdf: 0, iterations: 100000 },
    });
    assert.equal(confirmed.ok, true);
    assert.equal(tokenCalls, 1);
  });

  it('R6: stops weak Argon2id (passes or memory), allows 3/64 with any valid lanes, and refuses below hard limits', async () => {
    // Weak Argon2id (memory 32 < 64)
    const weakArgon = await makeFixture('Master-Pass-123!', 'argon-weak@example.test', {
      kdf: 1,
      iterations: 3,
      memory: 32,
      parallelism: 4,
    });
    let tokenCalls = 0;
    const ctrl1 = createBackgroundController(
      createMockExt().api,
      makeServerFetch(weakArgon, {
        onToken: () => {
          tokenCalls++;
          return new Response(
            JSON.stringify({ access_token: 'acc-1', refresh_token: 'tok-1', Key: weakArgon.wrappedUserKey }),
            { headers: { 'Content-Type': 'application/json' } },
          );
        },
      }),
    );
    const resWeak = await ctrl1.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: weakArgon.email,
      masterPassword: weakArgon.pw,
      stayDuration: '12h',
    });
    assert.equal(resWeak.ok, false);
    assert.equal(tokenCalls, 0);
    if (!resWeak.ok) assert.equal(resWeak.errorCode, 'weak_kdf');

    // Recommended Argon2id (3 passes, 64 MiB, 1 lane) connects without weak warning
    const okArgon = await makeFixture('Master-Pass-123!', 'argon-ok@example.test', {
      kdf: 1,
      iterations: 3,
      memory: 64,
      parallelism: 1,
    });
    const ctrl2 = createBackgroundController(createMockExt().api, makeServerFetch(okArgon));
    const resOk = await ctrl2.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: okArgon.email,
      masterPassword: okArgon.pw,
      stayDuration: '12h',
    });
    assert.equal(resOk.ok, true);

    // Below hard limit (PBKDF2 4999) stays refused even if acceptedWeakKdf is passed
    let hardTokenCalls = 0;
    const ctrl3 = createBackgroundController(
      createMockExt().api,
      makeServerFetch(okArgon, {
        onPrelogin: () =>
          new Response(JSON.stringify({ kdf: 0, kdfIterations: 4999 }), {
            headers: { 'Content-Type': 'application/json' },
          }),
        onToken: () => {
          hardTokenCalls++;
          return new Response('{}', { status: 500 });
        },
      }),
    );
    const resHard = await ctrl3.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: 'hard@example.test',
      masterPassword: 'Master-Pass-123!',
      stayDuration: '12h',
      acceptedWeakKdf: { kdf: 0, iterations: 4999 },
    });
    assert.equal(resHard.ok, false);
    assert.equal(hardTokenCalls, 0);
    if (!resHard.ok) assert.notEqual(resHard.errorCode, 'weak_kdf');
  });
});

describe('R9 & R10: true error classification during unlock (never falsely offline)', () => {
  it('R9: server key failing unwrap check during changed-password unlock is refused without saying offline', async () => {
    const fx = await makeFixture();
    let returnBadKey = false;
    const fetchImpl = makeServerFetch(fx, {
      onToken: () =>
        new Response(
          JSON.stringify({
            access_token: 'acc-1',
            refresh_token: 'tok-1',
            Key: returnBadKey
              ? '2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='
              : fx.wrappedUserKey,
          }),
          { headers: { 'Content-Type': 'application/json' } },
        ),
    });

    const mock = createMockExt();
    const ctrl = createBackgroundController(mock.api, fetchImpl);
    const conn = await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '12h',
    });
    assert.equal(conn.ok, true);
    await ctrl.handleMessage({ type: 'lock' });

    returnBadKey = true;
    const res = await ctrl.handleMessage({
      type: 'unlock',
      masterPassword: 'Different-New-Password!',
      stayDuration: '12h',
    });
    assert.equal(res.ok, false);
    if (!res.ok) {
      assert.equal(/offline/i.test(res.error), false, `R9 must not say offline: ${res.error}`);
      assert.match(res.error, /key|verif/i);
    }
  });

  it('R10: 429 and 500 on unlock return true rate-limit/server messages, never offline or wrong password', async () => {
    const fx = await makeFixture();
    let mode: 'ok' | '429' | '500' = 'ok';
    const fetchImpl = makeServerFetch(fx, {
      onToken: () => {
        if (mode === '429') return new Response('Too Many Requests', { status: 429 });
        if (mode === '500') return new Response('Internal Server Error', { status: 500 });
        return new Response(
          JSON.stringify({ access_token: 'acc-1', refresh_token: 'tok-1', Key: fx.wrappedUserKey }),
          { headers: { 'Content-Type': 'application/json' } },
        );
      },
    });

    const mock = createMockExt();
    const ctrl = createBackgroundController(mock.api, fetchImpl);
    await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '12h',
    });
    await ctrl.handleMessage({ type: 'lock' });

    mode = '429';
    const res429 = await ctrl.handleMessage({
      type: 'unlock',
      masterPassword: 'Typo-Password!',
      stayDuration: '12h',
    });
    assert.equal(res429.ok, false);
    if (!res429.ok) {
      assert.match(res429.error, /too many tries/i);
      assert.equal(/offline|wrong/i.test(res429.error), false);
    }

    mode = '500';
    const res500 = await ctrl.handleMessage({
      type: 'unlock',
      masterPassword: 'Typo-Password!',
      stayDuration: '12h',
    });
    assert.equal(res500.ok, false);
    if (!res500.ok) {
      assert.match(res500.error, /server had a problem/i);
      assert.equal(/offline|wrong/i.test(res500.error), false);
    }
  });
});

describe('The note on an open cached vault gives the true reason', () => {
  const SSO = 'This server only allows single sign-on (SSO), which notchkey doesn’t support yet.';
  const refused = (message: string) =>
    new Response(JSON.stringify({ message, errorModel: { message }, error: '' }), {
      status: 400,
      headers: { 'Content-Type': 'application/json' },
    });

  // An account that was synced before, whose session the server then ended
  async function endedSession() {
    const fx = await makeFixture();
    const server = {
      signIn: null as (() => Response) | null,
      ended: false,
      down: false,
      sync: null as (() => Response) | null,
    };
    const ok = makeServerFetch(fx);
    const fetchImpl: typeof fetch = async (input, init) => {
      if (server.down) throw new TypeError('Failed to fetch');
      const url = String(input);
      const refresh = String(init?.body ?? '').includes('grant_type=refresh_token');
      if (server.ended && url.endsWith('/api/sync')) return new Response('{}', { status: 401 });
      if (server.ended && refresh) return refused('invalid_grant');
      if (server.signIn && url.endsWith('/connect/token') && !refresh) return server.signIn();
      if (server.sync && url.endsWith('/api/sync')) return server.sync();
      return ok(input, init);
    };
    const mock = createMockExt();
    const start = () => createBackgroundController(mock.api, fetchImpl);
    const ctrl = start();
    const unlock = { type: 'unlock', masterPassword: fx.pw, stayDuration: '12h' } as const;
    await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '12h',
    });
    await ctrl.handleMessage({ type: 'sync' });
    server.ended = true;
    await ctrl.handleMessage({ type: 'sync' });
    server.ended = false;
    return { server, mock, ctrl, start, unlock };
  }

  const view = (res: BgResponse) => ({
    screen: res.state?.screen,
    items: res.state?.items.length,
    offline: res.state?.offline,
    note: res.state?.serverNote ?? null,
  });

  it('refused sign-in: says so after unlock, Sync now and a background restart, until sign-in works', async () => {
    const { server, ctrl, start, unlock } = await endedSession();
    server.signIn = () => refused('SSO sign-in is required');
    const expected = {
      screen: 'unlocked',
      items: 1,
      offline: false,
      note: { kind: 'refused', message: SSO },
    };
    assert.deepEqual(view(await ctrl.handleMessage(unlock)), expected);
    assert.deepEqual(view(await ctrl.handleMessage({ type: 'sync' })), expected);
    const restarted = start();
    assert.deepEqual(view(await restarted.handleMessage({ type: 'getState' })), expected);
    await restarted.handleMessage({ type: 'setStayDuration', stayDuration: '4h' });
    assert.deepEqual(view(await restarted.handleMessage({ type: 'getState' })), expected);

    server.signIn = null;
    const locked = view(await restarted.handleMessage({ type: 'lock' }));
    assert.equal(locked.note, null);
    assert.deepEqual(view(await restarted.handleMessage(unlock)), {
      ...expected,
      note: null,
    });
  });

  it('server down: says unreachable after unlock, Sync now and a background restart', async () => {
    const { server, ctrl, start, unlock } = await endedSession();
    server.down = true;
    const expected = { screen: 'unlocked', items: 1, offline: true, note: { kind: 'offline' } };
    assert.deepEqual(view(await ctrl.handleMessage(unlock)), expected);
    assert.deepEqual(view(await ctrl.handleMessage({ type: 'sync' })), expected);
    assert.deepEqual(view(await start().handleMessage({ type: 'getState' })), expected);
  });

  it('a server fault during sync is neither unreachable nor a refusal, and clears after a good sync', async () => {
    const { server, ctrl, unlock } = await endedSession();
    assert.equal(view(await ctrl.handleMessage(unlock)).note, null);
    server.sync = () => new Response('', { status: 503 });
    const res = view(await ctrl.handleMessage({ type: 'sync' }));
    assert.equal(res.offline, false);
    assert.deepEqual(res.note, {
      kind: 'problem',
      message: 'The server had a problem. Try again in a moment.',
    });
    server.sync = null;
    assert.equal(view(await ctrl.handleMessage({ type: 'sync' })).note, null);
  });

  it('a sync that fails after a lock leaves no note behind', async () => {
    const { server, mock, ctrl, unlock } = await endedSession();
    await ctrl.handleMessage(unlock);
    server.sync = () => {
      throw new TypeError('Failed to fetch');
    };
    const pending = ctrl.handleMessage({ type: 'sync' });
    await ctrl.handleMessage({ type: 'lock' });
    await pending;
    assert.equal(mock.sessionData.size, 0);
  });

  it('needsSignIn: on while only the master password can bring sync back, off after signing in', async () => {
    const { server, ctrl, unlock } = await endedSession();
    server.down = true;
    const open = await ctrl.handleMessage(unlock);
    assert.equal(open.state?.screen, 'unlocked');
    assert.equal(open.state?.needsSignIn, true);

    // The server is back, but there is nothing left to sync with
    server.down = false;
    assert.equal((await ctrl.handleMessage({ type: 'sync' })).state?.needsSignIn, true);

    // Signing in again while the server is down once more must still open the cached vault
    server.down = true;
    assert.equal((await ctrl.handleMessage({ type: 'lock' })).state?.needsSignIn, false);
    const still = await ctrl.handleMessage(unlock);
    assert.equal(still.state?.screen, 'unlocked');
    assert.equal(still.state?.items.length, 1);

    server.down = false;
    await ctrl.handleMessage({ type: 'lock' });
    const back = await ctrl.handleMessage(unlock);
    assert.equal(back.state?.needsSignIn, false);
    assert.equal(back.state?.serverNote, null);
  });

  it('a disabled account still does not open, and says why', async () => {
    const { server, mock, ctrl, unlock } = await endedSession();
    server.signIn = () => refused('This user has been disabled');
    const res = await ctrl.handleMessage(unlock);
    assert.equal(res.ok, false);
    assert.equal(!res.ok && res.error, 'This account is disabled. Contact whoever runs your server.');
    assert.notEqual(!res.ok && res.errorCode, 'auth', 'the password was right, so do not blame it');
    assert.equal(mock.sessionData.size, 0);
  });
});

describe('Backing out of a sign-in that is still running', () => {
  // Pauses the sign-in at the server, so the test decides what happens first
  async function paused() {
    const fx = await makeFixture();
    const gate = { on: false, reached: () => {}, open: () => {} };
    const base = makeServerFetch(fx);
    const fetchImpl: typeof fetch = async (input, init) => {
      if (gate.on && String(input).endsWith('/connect/token')) {
        const wait = new Promise<void>((r) => (gate.open = r));
        gate.reached();
        await wait;
      }
      return base(input, init);
    };
    const ext = createMockExt();
    const ctrl = createBackgroundController(ext.api, fetchImpl);
    const connect = {
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '12h',
      signInId: 'mine',
    } as const;
    const unlock = {
      type: 'unlock',
      masterPassword: fx.pw,
      stayDuration: '12h',
      signInId: 'mine',
    } as const;
    const pause = () => {
      gate.on = true;
      return new Promise<void>((r) => (gate.reached = r));
    };
    const go = () => {
      gate.on = false;
      gate.open();
    };
    const dropToken = () => {
      const account = ext.localData.get('account') as Record<string, unknown>;
      ext.localData.set('account', { ...account, encryptedRefreshToken: null });
      ext.localData.set('lockReason', { kind: 'session_ended', at: 1 });
    };
    return { ext, ctrl, connect, unlock, pause, go, dropToken };
  }
  const screen = async (ctrl: ReturnType<typeof createBackgroundController>) =>
    (await ctrl.handleMessage({ type: 'getState' })).state;

  it('setup: a sign-in that finishes later stores nothing and unlocks nothing', async () => {
    const { ext, ctrl, connect, pause, go } = await paused();
    const reached = pause();
    const pending = ctrl.handleMessage(connect);
    await reached;
    await ctrl.handleMessage({ type: 'cancelSignIn', mode: 'connect', signInId: 'mine' });
    go();
    await pending;
    assert.equal((await screen(ctrl))?.screen, 'setup');
    assert.equal(ext.localData.has('account'), false);
    assert.equal(ext.sessionData.size, 0);
  });

  it('setup: a sign-in that just finished is undone', async () => {
    const { ext, ctrl, connect } = await paused();
    await ctrl.handleMessage(connect);
    await ctrl.handleMessage({ type: 'cancelSignIn', mode: 'connect', signInId: 'mine' });
    assert.equal((await screen(ctrl))?.screen, 'setup');
    assert.equal(ext.localData.has('account'), false);
    assert.equal(ext.sessionData.size, 0);
  });

  it('unlock: stays locked with the same reason, and can be unlocked again', async () => {
    const { ext, ctrl, connect, unlock, pause, go, dropToken } = await paused();
    await ctrl.handleMessage(connect);
    await ctrl.handleMessage({ type: 'lock' });
    dropToken();
    const reached = pause();
    const pending = ctrl.handleMessage(unlock);
    await reached;
    await ctrl.handleMessage({ type: 'cancelSignIn', mode: 'unlock', signInId: 'mine' });
    go();
    await pending;
    const state = await screen(ctrl);
    assert.equal(state?.screen, 'locked');
    assert.equal(state?.lockReason?.kind, 'session_ended');
    assert.equal(ext.sessionData.size, 0);
    const again = { ...unlock, signInId: 'next try' };
    assert.equal((await ctrl.handleMessage(again)).state?.screen, 'unlocked');
  });

  it('unlock: one that just finished is locked again, and the account is kept', async () => {
    const { ext, ctrl, connect, unlock } = await paused();
    await ctrl.handleMessage(connect);
    await ctrl.handleMessage({ type: 'lock' });
    await ctrl.handleMessage(unlock);
    await ctrl.handleMessage({ type: 'cancelSignIn', mode: 'unlock', signInId: 'mine' });
    assert.equal((await screen(ctrl))?.screen, 'locked');
    assert.equal(ext.sessionData.size, 0);
    assert.equal(ext.localData.has('account'), true);
  });

  it('a sign-in in another tab is left alone, running or finished', async () => {
    const { ext, ctrl, connect, unlock, pause, go, dropToken } = await paused();
    const cancelOther = (mode: 'connect' | 'unlock') =>
      ctrl.handleMessage({ type: 'cancelSignIn', mode, signInId: 'other tab' });

    let reached = pause();
    let pending = ctrl.handleMessage(connect);
    await reached;
    await cancelOther('connect');
    go();
    await pending;
    assert.equal((await screen(ctrl))?.screen, 'syncing', 'the running sign-in was dropped');
    await ctrl.handleMessage({ type: 'sync' });
    await cancelOther('connect');
    await cancelOther('unlock');
    assert.equal((await screen(ctrl))?.screen, 'unlocked', 'the open vault was closed');

    await ctrl.handleMessage({ type: 'lock' });
    dropToken();
    reached = pause();
    pending = ctrl.handleMessage(unlock);
    await reached;
    await cancelOther('unlock');
    await cancelOther('connect');
    go();
    await pending;
    assert.equal((await screen(ctrl))?.screen, 'unlocked', 'the running unlock was dropped');
    assert.equal(ext.localData.has('syncCache'), true);
  });

  it('a finished sign-in is not undone once the vault was locked and opened again elsewhere', async () => {
    const { ctrl, connect, unlock } = await paused();
    await ctrl.handleMessage(connect);
    await ctrl.handleMessage({ type: 'lock' });
    await ctrl.handleMessage({ ...unlock, signInId: 'other tab' });
    await ctrl.handleMessage({ type: 'cancelSignIn', mode: 'connect', signInId: 'mine' });
    assert.equal((await screen(ctrl))?.screen, 'unlocked');
  });

  it('unlocking a vault that is already open does not make it this tab’s to lock', async () => {
    const { ctrl, connect, unlock } = await paused();
    await ctrl.handleMessage(connect);
    await ctrl.handleMessage({ type: 'sync' });
    await ctrl.handleMessage({ ...unlock, signInId: 'other tab' });
    await ctrl.handleMessage({ type: 'cancelSignIn', mode: 'unlock', signInId: 'other tab' });
    assert.equal((await screen(ctrl))?.screen, 'unlocked');
  });

  it('an old setup form never replaces the account that is already here', async () => {
    const { ext, ctrl, connect } = await paused();
    await ctrl.handleMessage(connect);
    await ctrl.handleMessage({ type: 'sync' });
    const before = structuredClone(Object.fromEntries(ext.localData));
    const late = { ...connect, email: 'someone-else@example.test', signInId: 'other tab' };
    const res = await ctrl.handleMessage(late);
    assert.equal(res.ok && res.state.email, connect.email);
    await ctrl.handleMessage({ type: 'cancelSignIn', mode: 'connect', signInId: 'other tab' });
    assert.deepEqual(Object.fromEntries(ext.localData), before);
    assert.equal((await screen(ctrl))?.screen, 'unlocked');
  });
});

const NO_ROOM =
  'notchkey couldn’t save to this computer. Free up some disk space, then try again. If that doesn’t help, restart your browser.';
const STILL_HERE =
  'Signing out didn’t finish. Your encrypted vault is still on this computer. Free up some disk space, then sign out again.';

describe('A sync that is stopped leaves the saved vault as it was', () => {
  it('redirect, too much data, and a vault that cannot be saved each give their own note', async () => {
    const fx = await makeFixture();
    let sync: (() => Response) | null = null;
    const base = makeServerFetch(fx);
    const hooks: HookCtrl = {};
    const mock = createMockExt(hooks);
    const ctrl = createBackgroundController(mock.api, async (input, init) =>
      sync && String(input).endsWith('/api/sync') ? sync() : base(input, init),
    );
    await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '12h',
    });
    await ctrl.handleMessage({ type: 'sync' });
    const saved = structuredClone(mock.localData.get('syncCache'));

    const expectNote = async (message: string) => {
      const { state } = await ctrl.handleMessage({ type: 'sync' });
      assert.deepEqual(state?.serverNote, { kind: 'problem', message });
      assert.equal(state?.screen, 'unlocked');
      assert.equal(state?.items.length, 1);
      assert.deepEqual(mock.localData.get('syncCache'), saved);
    };
    sync = () => new Response(null, { status: 308, headers: { Location: 'https://other.example.test' } });
    await expectNote('That address redirects somewhere else. Enter your server’s final address.');
    sync = () => new Response(new Uint8Array(65 * 1024 * 1024));
    await expectNote('The server sent more data than expected, so notchkey stopped.');
    sync = null;
    hooks.onLocalSet = (items) => {
      if ('syncCache' in items) throw new Error('QuotaExceededError');
    };
    await expectNote(NO_ROOM);
  });

  it('no room on the disk: unlocking says so, and the saved vault stays', async () => {
    const fx = await makeFixture();
    const hooks: HookCtrl = {};
    const mock = createMockExt(hooks);
    const ctrl = createBackgroundController(mock.api, makeServerFetch(fx));
    await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '12h',
    });
    await ctrl.handleMessage({ type: 'sync' });
    await ctrl.handleMessage({ type: 'lock' });
    const saved = structuredClone(mock.localData.get('syncCache'));
    hooks.onLocalSet = () => {
      throw new Error('IO error: /profile/000003.log: Unable to write (ChromeMethodBFE: 14)');
    };
    const res = await ctrl.handleMessage({ type: 'unlock', masterPassword: fx.pw, stayDuration: '12h' });
    assert.equal(res.ok, true);
    assert.equal(res.state?.screen, 'unlocked');
    assert.equal(res.state?.serverNote?.kind, 'problem');
    if (res.state?.serverNote?.kind === 'problem') {
      assert.equal(res.state.serverNote.message, NO_ROOM);
    }
    assert.deepEqual(mock.localData.get('syncCache'), saved);
  });
});

describe('A full disk never keeps a vault open', () => {
  const noSpace = () => {
    throw new Error('IO error: /profile/000005.ldb: FILE_ERROR_NO_SPACE');
  };

  async function open(stayDuration: '4h' | '7d' = '7d') {
    const fx = await makeFixture();
    const server = { ended: false, disabled: false, tokenCalls: 0 };
    const mock = createMockExt();
    const base = makeServerFetch(fx);
    const fetchImpl: typeof fetch = async (input, init) => {
      const refusal = (body: object, status: number) =>
        new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
      if (String(input).endsWith('/connect/token')) {
        server.tokenCalls++;
        if (server.disabled) return refusal({ message: 'This user has been disabled' }, 400);
        if (server.ended) return refusal({ error: 'invalid_grant' }, 400);
      }
      if ((server.ended || server.disabled) && String(input).endsWith('/api/sync')) return refusal({}, 401);
      return base(input, init);
    };
    const start = () => createBackgroundController(mock.api, fetchImpl);
    const ctrl = start();
    await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration,
      signInId: 'mine',
    });
    await ctrl.handleMessage({ type: 'sync' });
    const unlock = { type: 'unlock', masterPassword: fx.pw, stayDuration, signInId: 'again' } as const;
    /** From now on nothing can be written. Firefox even says a removal worked when it did not. */
    const fill = (removal: 'refused' | 'ignored' = 'refused') => {
      mock.hooks.onLocalSet = noSpace;
      mock.hooks.onLocalRemove = removal === 'refused' ? noSpace : () => 'ignored';
      mock.hooks.onLocalClear = noSpace;
    };
    const free = () => {
      mock.hooks.onLocalSet = mock.hooks.onLocalRemove = mock.hooks.onLocalClear = undefined;
    };
    const locked = async (res: BgResponse, reason: string) => {
      assert.equal(res.state?.screen, 'locked');
      assert.equal(res.state?.lockReason?.kind, reason);
      assert.equal(res.state?.items.length, 0);
      assert.equal(mock.sessionData.has('userKeyB64'), false, 'the key is still in memory');
      assert.equal(mock.sessionData.has('accessToken'), false);
      // Also after the background part stops: the browser keeps session memory, nothing else
      const later = await start().handleMessage({ type: 'getState' });
      assert.equal(later.state?.screen, 'locked');
      assert.equal(later.state?.lockReason?.kind, reason);
    };
    return { fx, server, mock, ctrl, start, unlock, fill, free, locked };
  }

  it('Lock', async () => {
    const { ctrl, fill, locked } = await open();
    fill();
    await locked(await ctrl.handleMessage({ type: 'lock' }), 'manual');
  });

  it('time ran out, noticed by the alarm or by opening the popup', async () => {
    for (const byAlarm of [true, false]) {
      const { ctrl, mock, fill, locked } = await open();
      fill();
      mock.sessionData.set('lockAt', Date.now() - 1000);
      if (byAlarm) await ctrl.handleAlarm('notchkey-autolock');
      await locked(await ctrl.handleMessage({ type: 'getState' }), 'timeout');
    }
  });

  it('server ended the session or disabled the account', async () => {
    for (const kind of ['ended', 'disabled'] as const) {
      const { server, ctrl, fill, locked, unlock } = await open();
      fill();
      server[kind] = true;
      await locked(
        await ctrl.handleMessage({ type: 'sync' }),
        kind === 'disabled' ? 'disabled' : 'session_ended',
      );
      const again = await ctrl.handleMessage(unlock);
      if (kind === 'disabled') {
        assert.equal(again.ok, false);
        assert.notEqual((await ctrl.handleMessage({ type: 'getState' })).state?.screen, 'unlocked');
      } else {
        assert.equal(again.ok, true);
        assert.equal(again.state?.screen, 'unlocked');
      }
    }
  });

  it('Back on an unlock that just finished', async () => {
    const { ctrl, unlock, fill, locked } = await open();
    await ctrl.handleMessage({ type: 'lock' });
    await ctrl.handleMessage(unlock);
    fill();
    await locked(
      await ctrl.handleMessage({ type: 'cancelSignIn', mode: 'unlock', signInId: 'again' }),
      'manual',
    );
  });

  it('browser restart: locked, and nothing unlocks by itself', async () => {
    const { mock, start, ctrl, fill } = await open();
    fill();
    await ctrl.handleMessage({ type: 'lock' });
    mock.sessionData.clear();
    const state = (await start().handleMessage({ type: 'getState' })).state;
    assert.equal(state?.screen, 'locked');
    assert.equal(state?.lockReason?.kind, 'restart');
  });

  it('a sync that was running cannot save or unlock anything after a lock or sign-out', async () => {
    for (const type of ['lock', 'signOut'] as const) {
      const { fx, mock, fill, free } = await open();
      let go = () => {};
      const waiting = new Promise<void>((r) => (go = r));
      let started = () => {};
      const running = new Promise<void>((r) => (started = r));
      const base = makeServerFetch(fx);
      const ctrl = createBackgroundController(mock.api, async (input, init) => {
        if (String(input).endsWith('/api/sync')) {
          started();
          await waiting;
        }
        return base(input, init);
      });
      const sync = ctrl.handleMessage({ type: 'sync' });
      await running;
      fill();
      await ctrl.handleMessage({ type });
      // The vault is opened again before the old reply comes, so only the epoch can stop it
      free();
      if (type === 'signOut') await ctrl.handleMessage({ type });
      const before = structuredClone(mock.localData.get('syncCache'));
      go();
      await sync;
      assert.deepEqual(mock.localData.get('syncCache'), before);
      assert.equal(mock.sessionData.has('userKeyB64'), false);
    }
  });

  it('sign-out: when deleting is refused, wiping the whole storage still works', async () => {
    const { ctrl, mock, fill } = await open();
    fill();
    mock.hooks.onLocalClear = undefined; // What a real Chrome does on a full disk
    const res = await ctrl.handleMessage({ type: 'signOut' });
    assert.equal(res.ok, true);
    assert.equal(res.state?.screen, 'setup');
    assert.equal(mock.localData.size, 0);
  });

  it('sign-out: if the browser keeps the data, notchkey says so, and finishes later', async () => {
    for (const removal of ['refused', 'ignored'] as const) {
      const { ctrl, mock, start, unlock, fill, free } = await open();
      fill(removal);
      if (removal === 'ignored') mock.hooks.onLocalClear = undefined;
      const clear = mock.api.storage.local.clear;
      if (removal === 'ignored') mock.api.storage.local.clear = async () => {};
      const res = await ctrl.handleMessage({ type: 'signOut' });
      assert.equal(!res.ok && res.error, STILL_HERE);
      assert.equal(res.state?.screen, 'locked');
      assert.equal(res.state?.signOutNote, STILL_HERE);
      assert.equal(mock.sessionData.has('userKeyB64'), false);
      const tryUnlock = await ctrl.handleMessage(unlock);
      assert.equal(!tryUnlock.ok && tryUnlock.error, STILL_HERE);

      free();
      mock.api.storage.local.clear = clear;
      const later = await start().handleMessage({ type: 'getState' });
      assert.equal(later.state?.screen, 'setup');
      assert.equal(mock.localData.has('account'), false);
      assert.equal(mock.localData.has('syncCache'), false);
    }
  });

  it('sign-out works when only writing is refused', async () => {
    const { ctrl, mock } = await open();
    mock.hooks.onLocalSet = noSpace;
    const res = await ctrl.handleMessage({ type: 'signOut' });
    assert.equal(res.ok && res.state.screen, 'setup');
    assert.equal(mock.localData.has('account'), false);
    assert.equal(mock.localData.has('syncCache'), false);
  });

  it('a shorter time counts at once, a longer one only when it is saved', async () => {
    const HOUR = 60 * 60 * 1000;
    const shorter = await open('7d');
    shorter.fill();
    const less = await shorter.ctrl.handleMessage({ type: 'setStayDuration', stayDuration: '4h' });
    assert.equal(
      !less.ok && less.error,
      `${NO_ROOM} This unlock will still lock sooner; your saved setting didn’t change.`,
    );
    assert.equal(less.state?.stayDuration, '7d');
    assert.ok((less.state?.lockAt ?? Infinity) <= Date.now() + 4 * HOUR);
    assert.equal(shorter.mock.sessionData.get('lockAt'), less.state?.lockAt);
    assert.equal(shorter.mock.alarms.get('notchkey-autolock'), less.state?.lockAt);

    const longer = await open('4h');
    longer.fill();
    for (const stayDuration of ['7d', 'browser'] as const) {
      const more = await longer.ctrl.handleMessage({ type: 'setStayDuration', stayDuration });
      assert.equal(!more.ok && more.error, NO_ROOM);
      assert.equal(more.state?.stayDuration, '4h');
      assert.ok((more.state?.lockAt ?? Infinity) <= Date.now() + 4 * HOUR);
    }
  });

  it('a theme that cannot be saved is reported, with the one really in force', async () => {
    const { ctrl, fill } = await open();
    fill();
    const res = await ctrl.handleMessage({ type: 'setTheme', theme: 'dark' });
    assert.equal(!res.ok && res.error, NO_ROOM);
    assert.equal(res.state?.theme, null);
  });

  it('unlock opens from memory with disk note, while sign-in refuses cleanly', async () => {
    const { fx, ctrl, unlock, fill, free, mock } = await open();
    await ctrl.handleMessage({ type: 'lock' });
    fill();
    const opened = await ctrl.handleMessage(unlock);
    assert.equal(opened.ok, true);
    assert.equal(opened.state?.screen, 'unlocked');
    assert.equal(opened.state?.serverNote?.kind, 'problem');
    if (opened.state?.serverNote?.kind === 'problem') {
      assert.equal(opened.state.serverNote.message, NO_ROOM);
    }
    free();
    await ctrl.handleMessage({ type: 'signOut' });
    fill();
    const res = await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '4h',
    });
    assert.equal(!res.ok && res.error, NO_ROOM);
    assert.equal(mock.localData.has('account'), false);
    assert.equal(mock.sessionData.has('userKeyB64'), false);
  });

  it('an old plaintext refresh token on a full disk does not stop the popup from opening', async () => {
    const { ctrl, mock, fill } = await open();
    mock.localData.set('account', { ...(mock.localData.get('account') as object), refreshToken: 'old' });
    fill();
    assert.equal((await ctrl.handleMessage({ type: 'getState' })).state?.screen, 'unlocked');
  });

  it('each single write failing in turn: every action answers, and nothing stays open that should not', async () => {
    const actions = ['lock', 'signOut', 'ended'] as const;
    for (const action of actions) {
      for (let failing = 1; failing <= 4; failing++) {
        const { ctrl, server, mock } = await open();
        let n = 0;
        const maybe = () => {
          if (++n === failing) noSpace();
        };
        mock.hooks.onLocalSet = mock.hooks.onLocalRemove = mock.hooks.onLocalClear = maybe;
        if (action === 'ended') server.ended = true;
        const res = await ctrl.handleMessage({ type: action === 'ended' ? 'sync' : action });
        assert.notEqual(res.state?.screen, 'unlocked', `${action}, write ${failing}`);
        assert.equal(mock.sessionData.has('userKeyB64'), false, `${action}, write ${failing}`);
        if (res.state?.screen === 'setup') assert.equal(mock.localData.has('account'), false);
      }
    }
  });
});

describe('Two tabs, one open vault', () => {
  it('a late unlock keeps the lock time and session of the tab that opened it', async () => {
    const fx = await makeFixture();
    const mock = createMockExt();
    const ctrl = createBackgroundController(mock.api, makeServerFetch(fx));
    await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '4h',
    });
    await ctrl.handleMessage({ type: 'sync' });
    const before = structuredClone(Object.fromEntries(mock.sessionData));
    const res = await ctrl.handleMessage({
      type: 'unlock',
      masterPassword: fx.pw,
      stayDuration: '7d',
      signInId: 'other tab',
    });
    assert.equal(res.ok && res.state.screen, 'unlocked');
    assert.deepEqual(Object.fromEntries(mock.sessionData), before);
  });

  it('a cancel without an ID does nothing', async () => {
    const fx = await makeFixture();
    const mock = createMockExt();
    const ctrl = createBackgroundController(mock.api, makeServerFetch(fx));
    const connect = {
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '4h',
    } as const;
    for (const signInId of [undefined, ''] as unknown as string[]) {
      await ctrl.handleMessage({ type: 'cancelSignIn', mode: 'connect', signInId });
      assert.equal((await ctrl.handleMessage(connect)).state?.screen, 'syncing');
      await ctrl.handleMessage({ type: 'sync' });
      await ctrl.handleMessage({ type: 'lock' });
      await ctrl.handleMessage({ type: 'cancelSignIn', mode: 'connect', signInId });
      assert.equal(mock.localData.has('account'), true, 'the account was removed');
      await ctrl.handleMessage({ type: 'signOut' });
    }
  });
});

describe('Dead saved session on unlock', () => {
  async function lockedWithDeadRefresh(
    passwordReply: (url: string, body: string) => Response | Promise<Response>,
    opts?: { refreshReply?: () => Response | Promise<Response> },
  ) {
    const fx = await makeFixture();
    const mock = createMockExt();
    let live = true;
    const base = makeServerFetch(fx);
    const seen: string[] = [];
    const fetchImpl: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const body = typeof init?.body === 'string' ? init.body : '';
      if (live) return base(input, init);
      seen.push(`${url}|${body.includes('refresh_token') ? 'refresh' : body.includes('grant_type=password') ? 'password' : 'other'}`);
      if (url.includes('/connect/token') && body.includes('refresh_token')) {
        return opts?.refreshReply
          ? opts.refreshReply()
          : new Response(JSON.stringify({ error: 'invalid_grant' }), {
              status: 400,
              headers: { 'content-type': 'application/json' },
            });
      }
      if (url.includes('/connect/token') && body.includes('grant_type=password')) {
        return passwordReply(url, body);
      }
      return base(input, init);
    };
    const ctrl = createBackgroundController(mock.api, fetchImpl);
    await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '4h',
    });
    await ctrl.handleMessage({ type: 'sync' });
    await ctrl.handleMessage({ type: 'lock' });
    live = false;
    return { fx, mock, ctrl, seen, base };
  }

  it('opens and syncs on the first password entry when the refresh token is dead', async () => {
    let sawOpenDuringPasswordAuth = false;
    const { fx, mock, ctrl, seen, base } = await lockedWithDeadRefresh(async (url, body) => {
      if (mock.sessionData.has('userKeyB64')) sawOpenDuringPasswordAuth = true;
      return base(url, { method: 'POST', body });
    });

    const res = await ctrl.handleMessage({
      type: 'unlock',
      masterPassword: fx.pw,
      stayDuration: '4h',
      signInId: 'u-1',
    });

    assert.equal(res.ok, true);
    assert.equal(res.state?.screen, 'unlocked');
    assert.equal(sawOpenDuringPasswordAuth, false, 'must not open vault before password sign-in answers');
    assert.equal(seen.filter((s) => s.endsWith('|password')).length, 1);
  });

  it('asks for two-step code on the first try when the refresh token is dead', async () => {
    const { fx, mock, ctrl } = await lockedWithDeadRefresh(
      () =>
        new Response(
          JSON.stringify({
            error: 'invalid_grant',
            TwoFactorProviders: ['0'],
            TwoFactorProviders2: { '0': null },
          }),
          { status: 400, headers: { 'content-type': 'application/json' } },
        ),
    );

    const res = await ctrl.handleMessage({
      type: 'unlock',
      masterPassword: fx.pw,
      stayDuration: '4h',
      signInId: 'u-2fa',
    });

    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.errorCode, '2fa_required');
    assert.equal(mock.sessionData.has('userKeyB64'), false);
  });

  it('keeps the vault shut with the disabled message on the first try', async () => {
    const { fx, mock, ctrl } = await lockedWithDeadRefresh(
      () =>
        new Response(
          JSON.stringify({
            error: 'invalid_grant',
            error_description: 'This user has been disabled.',
          }),
          { status: 400, headers: { 'content-type': 'application/json' } },
        ),
    );

    const res = await ctrl.handleMessage({
      type: 'unlock',
      masterPassword: fx.pw,
      stayDuration: '4h',
      signInId: 'u-disabled',
    });

    assert.equal(res.ok, false);
    if (!res.ok) assert.match(res.error, /disabled/i);
    assert.equal(mock.sessionData.has('userKeyB64'), false);
  });

  it('opens the saved vault with a refused note on non-disabled server refusals', async () => {
    const { fx, ctrl } = await lockedWithDeadRefresh(
      () =>
        new Response(
          JSON.stringify({
            error: 'invalid_grant',
            error_description: 'SSO login is required.',
          }),
          { status: 400, headers: { 'content-type': 'application/json' } },
        ),
    );

    const res = await ctrl.handleMessage({
      type: 'unlock',
      masterPassword: fx.pw,
      stayDuration: '4h',
      signInId: 'u-sso',
    });

    assert.equal(res.ok, true);
    assert.equal(res.state?.screen, 'unlocked');
    assert.equal(res.state?.serverNote?.kind, 'refused');
    assert.doesNotMatch(res.state?.serverNote?.message ?? '', /Can’t reach/i);
  });

  it('opens offline without a password sign-in when refresh cannot reach the server', async () => {
    const { fx, ctrl, seen } = await lockedWithDeadRefresh(
      () => {
        throw new Error('should not call password sign-in');
      },
      {
        refreshReply: () => {
          throw new TypeError('Failed to fetch');
        },
      },
    );

    const res = await ctrl.handleMessage({
      type: 'unlock',
      masterPassword: fx.pw,
      stayDuration: '4h',
      signInId: 'u-offline',
    });

    assert.equal(res.ok, true);
    assert.equal(res.state?.screen, 'unlocked');
    assert.equal(res.state?.offline, true);
    assert.equal(seen.filter((s) => s.endsWith('|password')).length, 0);
  });

  it('cancels a dead-token unlock cleanly if the user backs out mid-flight', async () => {
    let release!: () => void;
    const gate = new Promise<void>((r) => {
      release = r;
    });
    const { fx, mock, ctrl, base } = await lockedWithDeadRefresh(async (url, body) => {
      await gate;
      return base(url, { method: 'POST', body });
    });

    const pending = ctrl.handleMessage({
      type: 'unlock',
      masterPassword: fx.pw,
      stayDuration: '4h',
      signInId: 'u-cancel',
    });
    await new Promise((r) => setTimeout(r, 15));
    await ctrl.handleMessage({ type: 'cancelSignIn', mode: 'unlock', signInId: 'u-cancel' });
    release();
    await pending;

    assert.equal(mock.sessionData.has('userKeyB64'), false);
    assert.equal((await ctrl.handleMessage({ type: 'getState' })).state?.screen, 'locked');
  });

  it('does not claim the browser restarted after an unfinished sign-out', async () => {
    const fx = await makeFixture();
    const mock = createMockExt();
    const ctrl = createBackgroundController(mock.api, makeServerFetch(fx));
    await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '4h',
    });
    await ctrl.handleMessage({ type: 'sync' });
    const full = () => {
      throw new Error('QuotaExceededError: storage quota exceeded');
    };
    mock.hooks.onLocalSet = mock.hooks.onLocalRemove = mock.hooks.onLocalClear = full;
    const out = await ctrl.handleMessage({ type: 'signOut' });
    assert.equal(out.ok, false);
    assert.equal(out.state?.screen, 'locked');
    assert.equal(out.state?.lockReason, null);
    assert.ok(out.state?.signOutNote);
  });
});

describe('Local reset and sign-out during refresh', () => {
  it('resetLocal cancels a running sign-in so it cannot write the account back', async () => {
    const fx = await makeFixture();
    const mock = createMockExt();
    let release!: () => void;
    const gate = new Promise<void>((r) => {
      release = r;
    });
    const base = makeServerFetch(fx);
    const ctrl = createBackgroundController(mock.api, async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.includes('/connect/token')) await gate;
      return base(input, init);
    });

    const pending = ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '4h',
      signInId: 'c-reset',
    });
    await new Promise((r) => setTimeout(r, 15));
    const reset = await ctrl.handleMessage({ type: 'resetLocal' });
    assert.equal(reset.ok, true);
    assert.equal(reset.state?.screen, 'setup');
    release();
    await pending;

    assert.equal(mock.localData.has('account'), false);
    assert.equal(mock.sessionData.has('userKeyB64'), false);
    assert.equal((await ctrl.handleMessage({ type: 'getState' })).state?.screen, 'setup');
  });

  it('resetLocal during a running sync prevents sync from writing old data back', async () => {
    const fx = await makeFixture();
    const mock = createMockExt();
    let hold = false;
    let release!: () => void;
    const gate = new Promise<void>((r) => {
      release = r;
    });
    const base = makeServerFetch(fx);
    const ctrl = createBackgroundController(mock.api, async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (hold && url.includes('/api/sync')) await gate;
      return base(input, init);
    });

    await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '4h',
    });
    await ctrl.handleMessage({ type: 'sync' });
    hold = true;
    const syncing = ctrl.handleMessage({ type: 'sync' });
    await new Promise((r) => setTimeout(r, 15));
    const reset = await ctrl.handleMessage({ type: 'resetLocal' });
    assert.equal(reset.ok, true);
    assert.equal(reset.state?.screen, 'setup');
    release();
    await syncing;

    assert.equal(mock.localData.has('account'), false);
    assert.equal(mock.localData.has('syncCache'), false);
    assert.equal(mock.sessionData.has('userKeyB64'), false);
  });

  it('resetLocal clears unfinished sign-out state, handles full disk, works twice, then allows fresh sign-in', async () => {
    const fx = await makeFixture();
    const mock = createMockExt();
    const ctrl = createBackgroundController(mock.api, makeServerFetch(fx));
    const connect = {
      type: 'connect' as const,
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '4h' as const,
    };
    await ctrl.handleMessage(connect);
    await ctrl.handleMessage({ type: 'sync' });

    // Unfinished sign-out on a full disk
    const full = () => {
      throw new Error('QuotaExceededError: storage quota exceeded');
    };
    mock.hooks.onLocalSet = mock.hooks.onLocalRemove = mock.hooks.onLocalClear = full;
    const out = await ctrl.handleMessage({ type: 'signOut' });
    assert.equal(out.ok, false);

    // resetLocal while disk is still full: fails honestly, session key stays cleared
    const failReset = await ctrl.handleMessage({ type: 'resetLocal' });
    assert.equal(failReset.ok, false);
    assert.equal(mock.sessionData.has('userKeyB64'), false);

    // Free space: resetLocal twice in a row, then fresh sign-in works
    mock.hooks.onLocalSet = mock.hooks.onLocalRemove = mock.hooks.onLocalClear = undefined;
    const r1 = await ctrl.handleMessage({ type: 'resetLocal' });
    assert.equal(r1.ok, true);
    assert.equal(r1.state?.screen, 'setup');
    assert.equal(r1.state?.signOutNote, null);

    const r2 = await ctrl.handleMessage({ type: 'resetLocal' });
    assert.equal(r2.ok, true);
    assert.equal(r2.state?.screen, 'setup');

    const fresh = await ctrl.handleMessage(connect);
    assert.equal(fresh.ok, true);
    assert.equal(fresh.state?.screen, 'syncing');
  });

  it('sign-out during token refresh does not send prelogin or password sign-in', async () => {
    const fx = await makeFixture();
    const mock = createMockExt();
    let live = true;
    let release!: () => void;
    const gate = new Promise<void>((r) => {
      release = r;
    });
    const base = makeServerFetch(fx);
    const seen: string[] = [];
    const ctrl = createBackgroundController(mock.api, async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const body = typeof init?.body === 'string' ? init.body : '';
      if (live) return base(input, init);
      seen.push(url);
      if (url.includes('/connect/token') && body.includes('refresh_token')) {
        await gate;
        return new Response(JSON.stringify({ error: 'invalid_grant' }), {
          status: 400,
          headers: { 'content-type': 'application/json' },
        });
      }
      return base(input, init);
    });

    await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '4h',
    });
    await ctrl.handleMessage({ type: 'sync' });
    await ctrl.handleMessage({ type: 'lock' });
    live = false;

    const unlocking = ctrl.handleMessage({
      type: 'unlock',
      masterPassword: fx.pw,
      stayDuration: '4h',
      signInId: 'u-signout',
    });
    await new Promise((r) => setTimeout(r, 15));
    await ctrl.handleMessage({ type: 'signOut' });
    release();
    await unlocking;

    assert.equal(
      seen.some((u) => u.includes('/prelogin')),
      false,
      `should not call prelogin after sign-out: ${seen.join(', ')}`,
    );
    assert.equal(
      seen.filter((u) => u.includes('/connect/token')).length,
      1,
      `should not call password token after sign-out: ${seen.join(', ')}`,
    );
  });

  it('popup reset fallback bumps stateEpoch so a background waking up with old work cannot write back', async () => {
    const fx = await makeFixture();
    const mock = createMockExt();
    let release!: () => void;
    const gate = new Promise<void>((r) => {
      release = r;
    });
    const base = makeServerFetch(fx);
    const ctrl = createBackgroundController(mock.api, async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.includes('/connect/token')) await gate;
      return base(input, init);
    });

    const pending = ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '4h',
      signInId: 'c-fallback',
    });
    await new Promise((r) => setTimeout(r, 15));
    // Background didn't answer: popup runs its direct fallback
    await clearLocalFallback(mock.api);
    release();
    await pending;

    assert.equal(mock.localData.has('account'), false, 'old sign-in wrote account back after fallback');
    assert.equal(mock.sessionData.has('userKeyB64'), false);
    assert.equal((await ctrl.handleMessage({ type: 'getState' })).state?.screen, 'setup');
  });

  it('two tabs: resetLocal closes the vault for the other tab and allows a fresh sign-in', async () => {
    const fx = await makeFixture();
    const mock = createMockExt();
    const ctrl = createBackgroundController(mock.api, makeServerFetch(fx));
    const connect = {
      type: 'connect' as const,
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '4h' as const,
    };
    await ctrl.handleMessage(connect);
    await ctrl.handleMessage({ type: 'sync' });
    assert.equal((await ctrl.handleMessage({ type: 'getState' })).state?.screen, 'unlocked');

    // Tab A resets
    const reset = await ctrl.handleMessage({ type: 'resetLocal' });
    assert.equal(reset.ok, true);
    assert.equal(reset.state?.screen, 'setup');

    // Tab B checks state and tries to sync: must not see an open vault
    assert.equal((await ctrl.handleMessage({ type: 'getState' })).state?.screen, 'setup');
    const tabBSync = await ctrl.handleMessage({ type: 'sync' });
    assert.notEqual(tabBSync.state?.screen, 'unlocked');
    assert.equal(mock.sessionData.has('userKeyB64'), false);

    // Fresh sign-in works
    const fresh = await ctrl.handleMessage(connect);
    assert.equal(fresh.ok, true);
    assert.equal(fresh.state?.screen, 'syncing');
  });

  it('a failed resetLocal counts as an unfinished sign-out and blocks unlock until removed', async () => {
    const fx = await makeFixture();
    const mock = createMockExt();
    const ctrl = createBackgroundController(mock.api, makeServerFetch(fx));
    await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '4h',
    });
    await ctrl.handleMessage({ type: 'sync' });

    const full = () => {
      throw new Error('QuotaExceededError: storage quota exceeded');
    };
    mock.hooks.onLocalSet = mock.hooks.onLocalRemove = mock.hooks.onLocalClear = full;
    const failed = await ctrl.handleMessage({ type: 'resetLocal' });
    assert.equal(failed.ok, false);

    // While disk is still full, unlock must stay blocked by the unfinished sign-out
    const blocked = await ctrl.handleMessage({
      type: 'unlock',
      masterPassword: fx.pw,
      stayDuration: '4h',
    });
    assert.equal(blocked.ok, false);
    assert.equal(mock.sessionData.has('userKeyB64'), false);

    // Once space is freed, next read finishes removing the old account instead of allowing unlock
    mock.hooks.onLocalSet = mock.hooks.onLocalRemove = mock.hooks.onLocalClear = undefined;
    const after = await ctrl.handleMessage({ type: 'getState' });
    assert.equal(after.ok, true);
    assert.equal(after.state?.screen, 'setup');
    assert.equal(mock.localData.has('account'), false);
  });
});

describe('Full-disk unlock and 3s silent-server check (2a3)', () => {
  it('opens the saved vault from memory on a full disk with the disk note and chosen lock time', async () => {
    const fx = await makeFixture();
    const mock = createMockExt();
    const ctrl = createBackgroundController(mock.api, makeServerFetch(fx));
    await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '12h',
    });
    await ctrl.handleMessage({ type: 'sync' });
    await ctrl.handleMessage({ type: 'lock' });

    const full = () => {
      throw new Error('QuotaExceededError: storage quota exceeded');
    };
    mock.hooks.onLocalSet = mock.hooks.onLocalRemove = mock.hooks.onLocalClear = full;

    const res = await ctrl.handleMessage({
      type: 'unlock',
      masterPassword: fx.pw,
      stayDuration: '4h',
    });
    assert.equal(res.ok, true);
    assert.equal(res.state?.screen, 'unlocked');
    assert.equal(res.state?.stayDuration, '4h');
    assert.equal(res.state?.serverNote?.kind, 'problem');
    if (res.state?.serverNote?.kind === 'problem') {
      assert.match(res.state.serverNote.message, /disk space/i);
    }
  });

  it('opens the saved vault after the soft wait on a silent server, then syncs when it answers', async () => {
    const fx = await makeFixture();
    const mock = createMockExt();
    let live = true;
    let release!: () => void;
    const gate = new Promise<void>((r) => {
      release = r;
    });
    const base = makeServerFetch(fx);
    const ctrl = createBackgroundController(
      mock.api,
      async (input, init) => {
        const url = typeof input === 'string' ? input : input.toString();
        const body = typeof init?.body === 'string' ? init.body : '';
        if (!live && url.includes('/connect/token') && body.includes('refresh_token')) {
          await gate;
        }
        return base(input, init);
      },
      { fastCheckMs: 40 },
    );

    await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '4h',
    });
    await ctrl.handleMessage({ type: 'sync' });
    await ctrl.handleMessage({ type: 'lock' });
    live = false;

    const t0 = Date.now();
    const res = await ctrl.handleMessage({
      type: 'unlock',
      masterPassword: fx.pw,
      stayDuration: '4h',
    });
    const elapsed = Date.now() - t0;
    assert.equal(res.ok, true);
    assert.equal(res.state?.screen, 'unlocked');
    assert.ok(elapsed < 1000, `unlock waited too long: ${elapsed}ms`);

    // Server answers fine later -> syncs and clears note
    release();
    await new Promise((r) => setTimeout(r, 80));
    const after = await ctrl.handleMessage({ type: 'getState' });
    assert.equal(after.ok, true);
    assert.equal(after.state?.screen, 'unlocked');
    assert.equal(after.state?.serverNote, null);
  });

  it('locks with session_ended if a silent server turns out dead later', async () => {
    const fx = await makeFixture();
    const mock = createMockExt();
    let live = true;
    let release!: () => void;
    const gate = new Promise<void>((r) => {
      release = r;
    });
    const base = makeServerFetch(fx);
    const ctrl = createBackgroundController(
      mock.api,
      async (input, init) => {
        const url = typeof input === 'string' ? input : input.toString();
        const body = typeof init?.body === 'string' ? init.body : '';
        if (!live && url.includes('/connect/token') && body.includes('refresh_token')) {
          await gate;
          return new Response(JSON.stringify({ error: 'invalid_grant' }), {
            status: 400,
            headers: { 'content-type': 'application/json' },
          });
        }
        return base(input, init);
      },
      { fastCheckMs: 40 },
    );

    await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '4h',
    });
    await ctrl.handleMessage({ type: 'sync' });
    await ctrl.handleMessage({ type: 'lock' });
    live = false;

    const res = await ctrl.handleMessage({
      type: 'unlock',
      masterPassword: fx.pw,
      stayDuration: '4h',
    });
    assert.equal(res.ok, true);
    assert.equal(res.state?.screen, 'unlocked');

    release();
    await new Promise((r) => setTimeout(r, 80));
    const after = await ctrl.handleMessage({ type: 'getState' });
    assert.equal(after.state?.screen, 'locked');
    assert.equal(after.state?.lockReason?.kind, 'session_ended');
    assert.equal(after.state?.offline, false, 'locked screen must not say offline after server answered');
  });

  it('locks with disabled if a silent server turns out disabled later, and stays shut afterwards', async () => {
    const fx = await makeFixture();
    const mock = createMockExt();
    let live = true;
    let offlineNow = false;
    let release!: () => void;
    const gate = new Promise<void>((r) => {
      release = r;
    });
    const base = makeServerFetch(fx);
    const ctrl = createBackgroundController(
      mock.api,
      async (input, init) => {
        if (offlineNow) throw new TypeError('Failed to fetch');
        const url = typeof input === 'string' ? input : input.toString();
        const body = typeof init?.body === 'string' ? init.body : '';
        if (!live && url.includes('/connect/token') && body.includes('refresh_token')) {
          await gate;
          return new Response(
            JSON.stringify({
              error: 'invalid_grant',
              errorModel: { message: 'This user has been disabled.' },
              message: 'This user has been disabled.',
            }),
            { status: 400, headers: { 'content-type': 'application/json' } },
          );
        }
        return base(input, init);
      },
      { fastCheckMs: 40 },
    );

    await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '4h',
    });
    await ctrl.handleMessage({ type: 'sync' });
    await ctrl.handleMessage({ type: 'lock' });
    live = false;

    const res = await ctrl.handleMessage({
      type: 'unlock',
      masterPassword: fx.pw,
      stayDuration: '4h',
    });
    assert.equal(res.ok, true);
    assert.equal(res.state?.screen, 'unlocked');

    release();
    await new Promise((r) => setTimeout(r, 80));
    const after = await ctrl.handleMessage({ type: 'getState' });
    assert.equal(after.state?.screen, 'locked');
    assert.equal(after.state?.lockReason?.kind, 'disabled');
    assert.equal(after.state?.offline, false, 'locked screen must not say offline after disabled reply');

    // Known disabled account must NEVER open offline
    offlineNow = true;
    const retry = await ctrl.handleMessage({
      type: 'unlock',
      masterPassword: fx.pw,
      stayDuration: '4h',
    });
    assert.equal(retry.ok, false);
    assert.equal(mock.sessionData.has('userKeyB64'), false);
  });

  it('disabled error text, disabled survives manual lock/timeout/restart/full-disk, strict matcher, and late session_ended strips token', async () => {
    const fx = await makeFixture();
    const mock = createMockExt();
    let live = true;
    let mode: 'ok' | 'pw-login-disabled' | 'user-disabled' | 'ended' = 'ok';
    let release!: () => void;
    let gate = new Promise<void>((r) => {
      release = r;
    });
    const base = makeServerFetch(fx);
    const ctrl = createBackgroundController(
      mock.api,
      async (input, init) => {
        const url = typeof input === 'string' ? input : input.toString();
        const body = typeof init?.body === 'string' ? init.body : '';
        if (live) return base(input, init);
        if (url.includes('/connect/token') && body.includes('refresh_token')) {
          if (mode === 'pw-login-disabled') {
            return new Response(
              JSON.stringify({ message: 'Password login is disabled for this account.' }),
              { status: 400, headers: { 'content-type': 'application/json' } },
            );
          }
          if (mode === 'user-disabled') {
            return new Response(
              JSON.stringify({ message: 'This user has been disabled' }),
              { status: 400, headers: { 'content-type': 'application/json' } },
            );
          }
          if (mode === 'ended') {
            await gate;
            return new Response(JSON.stringify({ error: 'invalid_grant' }), {
              status: 400,
              headers: { 'content-type': 'application/json' },
            });
          }
        }
        return base(input, init);
      },
      { fastCheckMs: 40 },
    );

    await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '4h',
    });
    await ctrl.handleMessage({ type: 'sync' });
    await ctrl.handleMessage({ type: 'lock' });
    live = false;

    // "Password login is disabled" must NOT be classified as AccountDisabledError
    mode = 'pw-login-disabled';
    const pwDisabledRes = await ctrl.handleMessage({
      type: 'unlock',
      masterPassword: fx.pw,
      stayDuration: '4h',
    });
    assert.equal(pwDisabledRes.ok, true, 'Password login is disabled must not lock out via AccountDisabledError');
    await ctrl.handleMessage({ type: 'lock' });

    // AccountDisabledError on refresh must have non-empty default message and return state
    mode = 'user-disabled';
    const disRes = await ctrl.handleMessage({
      type: 'unlock',
      masterPassword: fx.pw,
      stayDuration: '4h',
    });
    assert.equal(disRes.ok, false);
    if (!disRes.ok) {
      assert.match(disRes.error, /disabled/i, 'AccountDisabledError must have non-empty message');
      assert.equal(disRes.state?.lockReason?.kind, 'disabled', 'must return updated state');
    }

    // manual lock (e.g. from second tab) and restart must NOT overwrite disabled
    await ctrl.handleMessage({ type: 'lock' });
    assert.equal((await ctrl.handleMessage({ type: 'getState' })).state?.lockReason?.kind, 'disabled');
    mock.sessionData.clear();
    assert.equal((await ctrl.handleMessage({ type: 'getState' })).state?.lockReason?.kind, 'disabled');

    // Re-enable (live=true) clears disabled
    live = true;
    const reEnabled = await ctrl.handleMessage({
      type: 'unlock',
      masterPassword: fx.pw,
      stayDuration: '4h',
    });
    assert.equal(reEnabled.ok, true);
    await ctrl.handleMessage({ type: 'lock' });

    // late session_ended strips encryptedRefreshToken
    live = false;
    mode = 'ended';
    gate = new Promise<void>((r) => {
      release = r;
    });
    const early = await ctrl.handleMessage({
      type: 'unlock',
      masterPassword: fx.pw,
      stayDuration: '4h',
    });
    assert.equal(early.ok, true);
    release();
    await new Promise((r) => setTimeout(r, 80));
    const acctAfter = mock.localData.get('account') as { encryptedRefreshToken: string | null };
    assert.equal(acctAfter.encryptedRefreshToken, null, 'late session_ended must strip encryptedRefreshToken');
  });

  it('re-enabled account unlocked on full disk replaces stale disabled on lock, timeout, and restart after freeing space', async () => {
    for (const mode of ['manual', 'timeout', 'stopped-bg'] as const) {
      const fx = await makeFixture();
      const mock = createMockExt();
      let disabled = false;
      let offline = false;
      const base = makeServerFetch(fx);
      const fetchImpl: typeof fetch = async (input, init) => {
        if (offline) throw new TypeError('Failed to fetch');
        const url = typeof input === 'string' ? input : input.toString();
        if (disabled && url.includes('/connect/token')) {
          return new Response(
            JSON.stringify({ message: 'This user has been disabled' }),
            { status: 400, headers: { 'content-type': 'application/json' } },
          );
        }
        return base(input, init);
      };
      let ctrl = createBackgroundController(mock.api, fetchImpl);
      await ctrl.handleMessage({
        type: 'connect',
        serverUrl: 'https://vault.example.test',
        email: fx.email,
        masterPassword: fx.pw,
        stayDuration: '4h',
      });
      await ctrl.handleMessage({ type: 'sync' });
      await ctrl.handleMessage({ type: 'lock' });

      // Account disabled -> refused, reason 'disabled' written to disk
      disabled = true;
      const ref = await ctrl.handleMessage({ type: 'unlock', masterPassword: fx.pw, stayDuration: '4h' });
      assert.equal(ref.ok, false);
      assert.equal((mock.localData.get('lockReason') as { kind: string })?.kind, 'disabled');

      // Re-enabled while disk is full -> unlock works from memory, delete of LOCAL_LOCK_REASON fails
      disabled = false;
      const full = () => {
        throw new Error('QuotaExceededError: storage quota exceeded');
      };
      mock.hooks.onLocalSet = mock.hooks.onLocalRemove = mock.hooks.onLocalClear = full;
      const opened = await ctrl.handleMessage({ type: 'unlock', masterPassword: fx.pw, stayDuration: '4h' });
      assert.equal(opened.ok, true);
      assert.equal(opened.state?.screen, 'unlocked');

      if (mode === 'stopped-bg') {
        ctrl = createBackgroundController(mock.api, fetchImpl);
      }

      if (mode === 'timeout') {
        mock.sessionData.set('lockAt', Date.now() - 1000);
        const timed = await ctrl.handleMessage({ type: 'getState' });
        assert.equal(timed.state?.screen, 'locked');
        assert.equal(timed.state?.lockReason?.kind, 'timeout', 'timeout must replace stale disabled');
      } else {
        const locked = await ctrl.handleMessage({ type: 'lock' });
        assert.equal(locked.state?.screen, 'locked');
        assert.equal(locked.state?.lockReason?.kind, 'manual', `${mode}: manual lock must replace stale disabled`);
      }

      // Free space, open popup (flushes unsaved to disk), restart browser, unlock offline
      mock.hooks.onLocalSet = mock.hooks.onLocalRemove = mock.hooks.onLocalClear = undefined;
      await ctrl.handleMessage({ type: 'getState' });
      mock.sessionData.clear();
      ctrl = createBackgroundController(mock.api, fetchImpl);
      const afterRestart = await ctrl.handleMessage({ type: 'getState' });
      assert.equal(
        afterRestart.state?.lockReason?.kind,
        mode === 'timeout' ? 'timeout' : 'manual',
        `${mode}: flushed reason must survive restart`,
      );
      offline = true;
      const offUnlock = await ctrl.handleMessage({ type: 'unlock', masterPassword: fx.pw, stayDuration: '4h' });
      assert.equal(offUnlock.ok, true, `${mode}: must open offline after restart`);
    }
  });

  it('rejects missing or invalid stayDuration in unlock before writing prefs or scheduling alarms', async () => {
    const fx = await makeFixture();
    const mock = createMockExt();
    const realCreate = mock.api.alarms.create;
    mock.api.alarms.create = async (name, info) => {
      if (info.when !== undefined && !Number.isFinite(info.when)) {
        throw new TypeError('Value must not be NaN or Infinity');
      }
      return realCreate(name, info);
    };
    const ctrl = createBackgroundController(mock.api, makeServerFetch(fx));
    const connected = await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '12h',
    });
    assert.equal(connected.ok, true);
    await ctrl.handleMessage({ type: 'lock' });

    for (const badStay of [undefined, '', '99h', 'toString', 42]) {
      const res = await ctrl.handleMessage({
        type: 'unlock',
        masterPassword: fx.pw,
        ...(badStay === undefined ? {} : { stayDuration: badStay }),
      } as never);
      assert.equal(res.ok, false, `expected unlock to reject stayDuration=${String(badStay)}`);
      assert.doesNotMatch(res.error ?? '', /NaN|Infinity|alarms/i);
      assert.equal((mock.localData.get('prefs') as { stayDuration?: unknown })?.stayDuration, '12h');
      assert.equal(mock.sessionData.has('userKeyB64'), false);
      assert.equal(mock.sessionData.has('lockAt'), false);
      assert.equal(mock.alarms.has('notchkey-autolock'), false);
    }

    // Valid unlock still works cleanly afterwards.
    const ok = await ctrl.handleMessage({ type: 'unlock', masterPassword: fx.pw, stayDuration: '4h' });
    assert.equal(ok.ok, true);
    assert.equal((mock.localData.get('prefs') as { stayDuration?: unknown })?.stayDuration, '4h');
  });

  it('rejects missing, invalid, or prototype stayDuration in connect and setStayDuration', async () => {
    const fx = await makeFixture();
    const badValues: unknown[] = [undefined, '', '99h', 'toString', '__proto__', 'constructor', 42];
    const installFiniteAlarmCheck = (mock: ReturnType<typeof createMockExt>) => {
      const realCreate = mock.api.alarms.create;
      mock.api.alarms.create = async (name, info) => {
        if (info.when !== undefined && !Number.isFinite(info.when)) {
          throw new TypeError('Value must not be NaN or Infinity');
        }
        return realCreate(name, info);
      };
    };

    const connectMock = createMockExt();
    installFiniteAlarmCheck(connectMock);
    let fetchCalls = 0;
    const baseFetch = makeServerFetch(fx);
    const countingFetch: typeof fetch = async (input, init) => {
      fetchCalls++;
      return baseFetch(input, init);
    };
    const connectCtrl = createBackgroundController(connectMock.api, countingFetch);

    for (const badStay of badValues) {
      const res = await connectCtrl.handleMessage({
        type: 'connect',
        serverUrl: 'https://vault.example.test',
        email: fx.email,
        masterPassword: fx.pw,
        ...(badStay === undefined ? {} : { stayDuration: badStay }),
      } as never);
      assert.equal(res.ok, false, `expected connect to reject stayDuration=${String(badStay)}`);
      assert.doesNotMatch(res.error ?? '', /NaN|Infinity|alarms/i);
      assert.equal(fetchCalls, 0);
      assert.equal(connectMock.localData.has('account'), false);
      assert.equal(connectMock.localData.has('prefs'), false);
      assert.equal(connectMock.sessionData.has('userKeyB64'), false);
      assert.equal(connectMock.sessionData.has('lockAt'), false);
      assert.equal(connectMock.alarms.has('notchkey-autolock'), false);
    }

    const okConnect = await connectCtrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '4h',
    });
    assert.equal(okConnect.ok, true);
    assert.equal((connectMock.localData.get('prefs') as { stayDuration?: unknown })?.stayDuration, '4h');
    assert.equal(Number.isFinite(connectMock.sessionData.get('lockAt')), true);

    const stayMock = createMockExt();
    installFiniteAlarmCheck(stayMock);
    const stayCtrl = createBackgroundController(stayMock.api, makeServerFetch(fx));
    const connected = await stayCtrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '12h',
    });
    assert.equal(connected.ok, true);
    const lockAtBefore = stayMock.sessionData.get('lockAt');
    const alarmBefore = stayMock.alarms.get('notchkey-autolock');

    for (const badStay of badValues) {
      const res = await stayCtrl.handleMessage({
        type: 'setStayDuration',
        ...(badStay === undefined ? {} : { stayDuration: badStay }),
      } as never);
      assert.equal(res.ok, false, `expected setStayDuration to reject stayDuration=${String(badStay)}`);
      assert.doesNotMatch(res.error ?? '', /NaN|Infinity|alarms/i);
      assert.equal((stayMock.localData.get('prefs') as { stayDuration?: unknown })?.stayDuration, '12h');
      assert.equal(stayMock.sessionData.get('lockAt'), lockAtBefore);
      assert.equal(stayMock.alarms.get('notchkey-autolock'), alarmBefore);
    }

    const okStay = await stayCtrl.handleMessage({ type: 'setStayDuration', stayDuration: '4h' });
    assert.equal(okStay.ok, true);
    assert.equal((stayMock.localData.get('prefs') as { stayDuration?: unknown })?.stayDuration, '4h');
  });

  it('connect masks unexpected errors and preserves SaveError messages', async () => {
    const fx = await makeFixture();

    const unexpectedMock = createMockExt({
      onSessionSet(items) {
        if ('signInId' in items) {
          throw new Error('internal secret boom');
        }
      },
    });
    const unexpectedCtrl = createBackgroundController(unexpectedMock.api, makeServerFetch(fx));
    const unexpectedRes = await unexpectedCtrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '4h',
    });
    assert.equal(unexpectedRes.ok, false);
    assert.equal(unexpectedRes.error, 'Could not connect to the server.');
    assert.equal(unexpectedRes.errorCode, undefined);

    const saveFailMock = createMockExt({
      onLocalSet(items) {
        if ('account' in items) {
          throw new Error('QuotaExceededError: raw browser disk detail');
        }
      },
    });
    const saveFailCtrl = createBackgroundController(saveFailMock.api, makeServerFetch(fx));
    const saveFailRes = await saveFailCtrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '4h',
    });
    assert.equal(saveFailRes.ok, false);
    assert.equal(
      saveFailRes.error,
      'notchkey couldn’t save to this computer. Free up some disk space, then try again. If that doesn’t help, restart your browser.',
    );
    assert.doesNotMatch(saveFailRes.error ?? '', /QuotaExceededError|raw browser disk detail/i);
  });

  it('gates non-local plain HTTP behind allowHttp and still refuses HTTPS-to-HTTP redirects', async () => {
    const fx = await makeFixture('Master-Pass-123!', 'http-opt-in@example.test', {
      kdf: 0,
      iterations: 600000,
    });
    const calls: string[] = [];
    const baseFetch = makeServerFetch(fx);
    const trackingFetch: typeof fetch = async (input, init) => {
      calls.push(String(input));
      return baseFetch(input, init);
    };

    const mock = createMockExt();
    const ctrl = createBackgroundController(mock.api, trackingFetch);

    // 1. Omitted allowHttp stops before any fetch call.
    const warnedDefault = await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'http://vault.example.test:8080',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '4h',
    });
    assert.equal(warnedDefault.ok, false);
    if (!warnedDefault.ok) {
      assert.equal(warnedDefault.errorCode, 'http_warning');
      assert.equal(warnedDefault.error, 'This address uses plain HTTP, not HTTPS.');
    }
    assert.equal(calls.length, 0);

    // 2. Explicit allowHttp: false also stops before any fetch call.
    const warnedFalse = await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'http://192.0.2.10:8080',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '4h',
      allowHttp: false,
    });
    assert.equal(warnedFalse.ok, false);
    if (!warnedFalse.ok) assert.equal(warnedFalse.errorCode, 'http_warning');
    assert.equal(calls.length, 0);

    // 3. Explicit allowHttp: true connects and keeps http:// in stored account.serverUrl.
    const accepted = await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'http://vault.example.test:8080',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '4h',
      allowHttp: true,
    });
    assert.equal(accepted.ok, true);
    assert.equal((mock.localData.get('account') as { serverUrl?: string } | undefined)?.serverUrl, 'http://vault.example.test:8080');
    assert.ok(calls.length > 0);
    assert.ok(calls.every((u) => u.startsWith('http://vault.example.test:8080/')));

    // 4. Subsequent sync reads stored http:// account.serverUrl without rejecting it.
    const callsBeforeSync = calls.length;
    const synced = await ctrl.handleMessage({ type: 'sync' });
    assert.equal(synced.ok, true);
    assert.ok(calls.length > callsBeforeSync);

    // 5. Lock -> unlock cycle still uses stored http:// account.serverUrl without rejecting it.
    const locked = await ctrl.handleMessage({ type: 'lock' });
    assert.equal(locked.ok, true);
    if (locked.ok) assert.equal(locked.state.screen, 'locked');
    const unlocked = await ctrl.handleMessage({
      type: 'unlock',
      masterPassword: fx.pw,
      stayDuration: '4h',
    });
    assert.equal(unlocked.ok, true);
    if (unlocked.ok) {
      assert.equal(unlocked.state.serverUrl, 'http://vault.example.test:8080');
      assert.notEqual(unlocked.state.screen, 'locked');
    }

    // 6. Silent HTTPS-to-HTTP redirect is still refused with redirect: 'manual'.
    const downgradeTargets: string[] = [];
    const redirectFetch: typeof fetch = async (input, init) => {
      downgradeTargets.push(String(input));
      if (init?.redirect === 'manual') {
        return new Response(null, {
          status: 302,
          headers: { Location: 'http://vault.example.test/api/accounts/prelogin/password' },
        });
      }
      downgradeTargets.push('http://followed-unexpectedly');
      return new Response('{}', { headers: { 'Content-Type': 'application/json' } });
    };
    const redirectMock = createMockExt();
    const redirectCtrl = createBackgroundController(redirectMock.api, redirectFetch);
    const downgraded = await redirectCtrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '4h',
    });
    assert.equal(downgraded.ok, false);
    if (!downgraded.ok) {
      assert.equal(downgraded.errorCode, 'invalid_url');
      assert.match(downgraded.error, /redirects/i);
    }
    assert.equal(downgradeTargets.length, 1);
  });

  it('gates reprompt getItemDetail and all copyItemValue targets until verified, and fails closed after expiry or lock', async () => {
    let clock = Date.now();
    const fx = await makeFixture('Master-Pass-123!', 'reprompt@example.test');
    const enc = (s: string) => encryptV1(utf8ToBytes(s), fx.userKey);
    const repromptCipher = {
      id: 'rep-gate-1',
      type: 1,
      reprompt: 1,
      favorite: true,
      name: await enc('Protected Vault'),
      notes: await enc('Sensitive recovery instructions'),
      fields: [
        { type: 0, name: await enc('Account Note'), value: await enc('visible-custom-val') },
        { type: 1, name: await enc('PIN'), value: await enc('hidden-pin-42') },
      ],
      login: {
        username: await enc('admin@secret.example'),
        password: await enc('Super-Secret-Pw!'),
        totp: await enc('JBSWY3DPEHPK3PXP'),
        uris: [{ uri: await enc('https://secret.example/admin') }],
      },
      deletedDate: null,
    };
    const mock = createMockExt();
    const ctrl = createBackgroundController(
      mock.api,
      makeServerFetch(fx, {
        onSync: () =>
          new Response(
            JSON.stringify({
              profile: { key: fx.wrappedUserKey, privateKey: null, organizations: [] },
              ciphers: [repromptCipher],
            }),
            { headers: { 'Content-Type': 'application/json' } },
          ),
      }),
      {
        now: () => clock,
        repromptTtlMs: 60_000,
        repromptBackoffMs: [500, 1000],
      },
    );

    const conn = await ctrl.handleMessage({
      type: 'connect',
      serverUrl: 'https://vault.example.test',
      email: fx.email,
      masterPassword: fx.pw,
      stayDuration: '4h',
    });
    assert.equal(conn.ok, true);
    const synced = await ctrl.handleMessage({ type: 'sync' });
    assert.equal(synced.ok, true);

    const allTargets = [
      { kind: 'username' as const },
      { kind: 'notes' as const },
      { kind: 'uri' as const, index: 0 },
      { kind: 'password' as const },
      { kind: 'totp' as const },
      { kind: 'field' as const, index: 0 },
      { kind: 'field' as const, index: 1 },
    ];

    // 1. Before verification: getItemDetail omits username, notes, URIs, and custom field values
    const lockedDet = await ctrl.handleItemMessage({ type: 'getItemDetail', itemId: 'rep-gate-1' });
    assert.equal(lockedDet.ok, true);
    if (!lockedDet.ok || !('detail' in lockedDet)) throw new Error('expected detail');
    assert.equal(lockedDet.repromptGranted, false);
    assert.equal(lockedDet.detail.id, 'rep-gate-1');
    assert.equal(lockedDet.detail.name, 'Protected Vault');
    assert.equal(lockedDet.detail.host, 'secret.example');
    assert.equal(lockedDet.detail.reprompt, true);
    assert.equal(lockedDet.detail.favorite, true);
    assert.equal(lockedDet.detail.hasPassword, true);
    assert.equal(lockedDet.detail.hasTotp, true);
    assert.equal(lockedDet.detail.username, '');
    assert.equal(lockedDet.detail.notes, '');
    assert.deepEqual(lockedDet.detail.uris, []);
    assert.equal(lockedDet.detail.omittedUriCount, 0);
    assert.deepEqual(lockedDet.detail.fields, []);
    assert.equal(lockedDet.detail.passwordRevisionDate, null);

    // Raw response must not leak any secret/metadata value
    const rawLocked = JSON.stringify(lockedDet);
    for (const secret of [
      'admin@secret.example',
      'Sensitive recovery instructions',
      'https://secret.example/admin',
      'visible-custom-val',
      'hidden-pin-42',
      'Super-Secret-Pw!',
      'JBSWY3DPEHPK3PXP',
    ]) {
      assert.equal(rawLocked.includes(secret), false, `locked detail leaked ${secret}`);
    }

    // 2. Before verification: copyItemValue fails closed with reprompt_required for ALL targets
    for (const target of allTargets) {
      const res = await ctrl.handleItemMessage({ type: 'copyItemValue', itemId: 'rep-gate-1', target });
      assert.equal(res.ok, false, `expected ${target.kind} copy to fail closed`);
      if (!res.ok) assert.equal(res.reason, 'reprompt_required');
    }

    // 3. After verifyReprompt: getItemDetail returns full fields and copyItemValue succeeds for all targets
    const verified = await ctrl.handleItemMessage({
      type: 'verifyReprompt',
      itemId: 'rep-gate-1',
      masterPassword: fx.pw,
    });
    assert.equal(verified.ok, true);

    const openDet = await ctrl.handleItemMessage({ type: 'getItemDetail', itemId: 'rep-gate-1' });
    assert.equal(openDet.ok, true);
    if (!openDet.ok || !('detail' in openDet)) throw new Error('expected open detail');
    assert.equal(openDet.repromptGranted, true);
    assert.equal(openDet.detail.username, 'admin@secret.example');
    assert.equal(openDet.detail.notes, 'Sensitive recovery instructions');
    assert.equal(openDet.detail.uris.length, 1);
    assert.equal(openDet.detail.uris[0]?.uri, 'https://secret.example/admin');
    assert.equal(openDet.detail.fields.length, 2);
    assert.equal(
      openDet.detail.fields[0]?.type === 'text' ? openDet.detail.fields[0].value : null,
      'visible-custom-val',
    );
    assert.equal(openDet.detail.fields[1]?.type, 'hidden');
    assert.equal('value' in openDet.detail.fields[1]!, false);

    const expectedByKind = new Map<string, string | RegExp>([
      ['username', 'admin@secret.example'],
      ['notes', 'Sensitive recovery instructions'],
      ['uri', 'https://secret.example/admin'],
      ['password', 'Super-Secret-Pw!'],
      ['totp', /^\d{6}$/],
      ['field:1', 'hidden-pin-42'],
    ]);
    for (const target of allTargets.filter((t) => !(t.kind === 'field' && t.index === 0))) {
      const res = await ctrl.handleItemMessage({ type: 'copyItemValue', itemId: 'rep-gate-1', target });
      assert.equal(res.ok, true, `expected ${target.kind} copy to succeed after verify`);
      if (!res.ok || !('value' in res)) throw new Error('expected value');
      const key = target.kind === 'field' ? `field:${target.index}` : target.kind;
      const expected = expectedByKind.get(key)!;
      if (expected instanceof RegExp) assert.match(res.value, expected);
      else assert.equal(res.value, expected);
    }

    // 4. After allowance expiry: fails closed again
    clock += 60_000;
    const expiredDet = await ctrl.handleItemMessage({ type: 'getItemDetail', itemId: 'rep-gate-1' });
    assert.equal(expiredDet.ok, true);
    if (!expiredDet.ok || !('detail' in expiredDet)) throw new Error('expected expired detail');
    assert.equal(expiredDet.repromptGranted, false);
    assert.equal(expiredDet.detail.username, '');
    assert.equal(expiredDet.detail.notes, '');
    assert.deepEqual(expiredDet.detail.uris, []);
    assert.deepEqual(expiredDet.detail.fields, []);
    for (const target of allTargets) {
      const res = await ctrl.handleItemMessage({ type: 'copyItemValue', itemId: 'rep-gate-1', target });
      assert.equal(res.ok, false, `expected ${target.kind} copy to fail closed after expiry`);
      if (!res.ok) assert.equal(res.reason, 'reprompt_required');
    }

    // 5. Re-verify then lock: fails closed with locked
    const reVerified = await ctrl.handleItemMessage({
      type: 'verifyReprompt',
      itemId: 'rep-gate-1',
      masterPassword: fx.pw,
    });
    assert.equal(reVerified.ok, true);
    await ctrl.handleMessage({ type: 'lock' });
    const lockedAfterLock = await ctrl.handleItemMessage({ type: 'getItemDetail', itemId: 'rep-gate-1' });
    assert.equal(lockedAfterLock.ok, false);
    if (!lockedAfterLock.ok) assert.equal(lockedAfterLock.reason, 'locked');
    for (const target of allTargets) {
      const res = await ctrl.handleItemMessage({ type: 'copyItemValue', itemId: 'rep-gate-1', target });
      assert.equal(res.ok, false);
      if (!res.ok) assert.equal(res.reason, 'locked');
    }
  });
});
