import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  clampLockMinutes,
  computeLockAt,
  CUSTOM_LOCK_MAX_MINUTES,
  CUSTOM_LOCK_MIN_MINUTES,
  DEFAULT_CUSTOM_LOCK_MINUTES,
  formatLockReason,
  formatMinutesLabel,
  isStayDuration,
  isValidCustomLockMinutes,
  resolveSessionStatus,
  STAY_DURATIONS_MS,
  STAY_LABELS,
} from '../src/lock/state.js';
import { createBackgroundController } from '../src/background/controller.js';
import { bytesToBase64, utf8ToBytes } from '../src/crypto/bytes.js';
import { encryptV1 } from '../src/crypto/enc-v1.js';
import { deriveMasterKey, stretchMasterKey } from '../src/crypto/kdf.js';
import { LOCAL_ACCOUNT, LOCAL_PREFS, LOCAL_SYNC_CACHE } from '../src/platform/storage-keys.js';
import type { IdleState, WebExtApi } from '../src/platform/ext.js';
import type { KdfParams, StoredAccount } from '../src/types/vault.js';

const ROOT = process.cwd();
const TEST_EMAIL = 'lock-user@example.test';
const TEST_PW = 'CorrectHorseBattery-2026!';
const TEST_KDF: KdfParams = { kdf: 0, iterations: 600_000 };

function createMockExt(opts: { idlePerm?: boolean; hasIdleApi?: boolean } = {}) {
  const local = new Map<string, unknown>();
  const session = new Map<string, unknown>();
  const alarms = new Map<string, number>();
  const idleListeners: Array<(state: IdleState) => void> = [];
  const permRemovedListeners: Array<(perms: { origins?: string[]; permissions?: string[] }) => void> = [];
  let idleIntervalSeconds: number | null = null;
  let idlePerm = opts.idlePerm ?? false;

  const makeArea = (store: Map<string, unknown>) => ({
    async get(keys?: string | string[] | null) {
      const out: Record<string, unknown> = {};
      if (!keys) {
        for (const [k, v] of store) out[k] = structuredClone(v);
        return out;
      }
      for (const k of Array.isArray(keys) ? keys : [keys]) {
        if (store.has(k)) out[k] = structuredClone(store.get(k));
      }
      return out;
    },
    async set(items: Record<string, unknown>) {
      for (const [k, v] of Object.entries(items)) store.set(k, structuredClone(v));
    },
    async remove(keys: string | string[]) {
      for (const k of Array.isArray(keys) ? keys : [keys]) store.delete(k);
    },
    async clear() {
      store.clear();
    },
  });

  const ext: WebExtApi = {
    storage: {
      local: makeArea(local),
      session: makeArea(session),
    },
    alarms: {
      create(name, info) {
        if (typeof info.when === 'number') alarms.set(name, info.when);
      },
      async clear(name) {
        return alarms.delete(name);
      },
      onAlarm: { addListener() {} },
    },
    permissions: {
      async contains(perms) {
        if (perms.permissions?.includes('idle')) return idlePerm;
        return false;
      },
      async request(perms) {
        if (perms.permissions?.includes('idle')) return idlePerm;
        return false;
      },
      onRemoved: {
        addListener(cb) {
          permRemovedListeners.push(cb);
        },
      },
    },
    ...(opts.hasIdleApi !== false
      ? {
          idle: {
            setDetectionInterval(sec: number) {
              idleIntervalSeconds = sec;
            },
            onStateChanged: {
              addListener(cb: (s: IdleState) => void) {
                idleListeners.push(cb);
              },
            },
          },
        }
      : {}),
    runtime: {
      sendMessage: async () => undefined as never,
      getURL: (p) => `chrome-extension://test/${p}`,
      onMessage: { addListener() {} },
    },
  };

  return {
    ext,
    local,
    session,
    alarms,
    getIdleInterval: () => idleIntervalSeconds,
    setIdlePerm(v: boolean) {
      idlePerm = v;
      if (!v) {
        for (const cb of permRemovedListeners) cb({ permissions: ['idle'] });
      }
    },
    async emitIdle(state: IdleState) {
      for (const cb of idleListeners) cb(state);
      await new Promise((r) => setTimeout(r, 25));
    },
  };
}

async function seedUnlockedAccount(mock: ReturnType<typeof createMockExt>, now: number) {
  const mk = await deriveMasterKey(TEST_PW, TEST_EMAIL, TEST_KDF);
  const stretched = await stretchMasterKey(mk);
  const userKey = new Uint8Array(64).fill(0x55);
  const wrapped = await encryptV1(userKey, stretched);
  const acct: StoredAccount = {
    serverUrl: 'https://vault.example.test',
    email: TEST_EMAIL,
    kdf: TEST_KDF,
    wrappedUserKey: wrapped,
    deviceId: 'dev-lock-1',
    encryptedRefreshToken: null,
  };
  await mock.ext.storage.local.set({
    [LOCAL_ACCOUNT]: acct,
    [LOCAL_PREFS]: { stayDuration: '12h', theme: null },
    [LOCAL_SYNC_CACHE]: { syncedAt: now, ciphers: [] },
  });
  await mock.ext.storage.session.set({
    userKeyB64: bytesToBase64(userKey),
    userKeyVersion: 1,
    accessToken: 'tok-1',
    lockAt: now + 12 * 60 * 60 * 1000,
    stayDuration: '12h',
  });
}

describe('T2 #7: Expanded auto-lock presets & custom validation', () => {
  const T0 = Date.UTC(2027, 0, 1, 9, 0, 0);

  it('supports browser, 15m, 1h, 4h, 12h, 24h, 7d, and custom presets', () => {
    assert.deepEqual(Object.keys(STAY_LABELS), [
      'browser',
      '15m',
      '1h',
      '4h',
      '12h',
      '24h',
      '7d',
      'custom',
    ]);
    assert.equal(STAY_DURATIONS_MS['15m'], 15 * 60 * 1000);
    assert.equal(STAY_DURATIONS_MS['1h'], 60 * 60 * 1000);
    assert.equal(STAY_DURATIONS_MS['4h'], 4 * 60 * 60 * 1000);
    assert.equal(STAY_DURATIONS_MS['12h'], 12 * 60 * 60 * 1000);
    assert.equal(STAY_DURATIONS_MS['24h'], 24 * 60 * 60 * 1000);
    assert.equal(STAY_DURATIONS_MS['7d'], 7 * 24 * 60 * 60 * 1000);

    for (const k of Object.keys(STAY_LABELS)) {
      assert.equal(isStayDuration(k), true);
    }
    assert.equal(isStayDuration('99h'), false);
    assert.equal(isStayDuration('__proto__'), false);

    assert.equal(computeLockAt('browser', T0), null);
    assert.equal(computeLockAt('15m', T0), T0 + 15 * 60 * 1000);
    assert.equal(computeLockAt('1h', T0), T0 + 60 * 60 * 1000);
    assert.equal(computeLockAt('24h', T0), T0 + 24 * 60 * 60 * 1000);
    assert.equal(computeLockAt('custom', T0, 45), T0 + 45 * 60 * 1000);
  });

  it('clamps and validates custom minutes (1..10080)', () => {
    assert.equal(clampLockMinutes(0), CUSTOM_LOCK_MIN_MINUTES);
    assert.equal(clampLockMinutes(-10), CUSTOM_LOCK_MIN_MINUTES);
    assert.equal(clampLockMinutes(99999), CUSTOM_LOCK_MAX_MINUTES);
    assert.equal(clampLockMinutes(12.9), 12);
    assert.equal(clampLockMinutes(Number.NaN), DEFAULT_CUSTOM_LOCK_MINUTES);
    assert.equal(clampLockMinutes(Number.POSITIVE_INFINITY), DEFAULT_CUSTOM_LOCK_MINUTES);

    assert.equal(isValidCustomLockMinutes(1), true);
    assert.equal(isValidCustomLockMinutes(10080), true);
    assert.equal(isValidCustomLockMinutes(0), false);
    assert.equal(isValidCustomLockMinutes(-1), false);
    assert.equal(isValidCustomLockMinutes(1.5), false);
    assert.equal(isValidCustomLockMinutes(10081), false);
    assert.equal(isValidCustomLockMinutes(Number.NaN), false);
    assert.equal(isValidCustomLockMinutes('30'), false);
  });

  it('formats custom timeout and idle lock reasons clearly', () => {
    assert.equal(formatMinutesLabel(1), '1 minute');
    assert.equal(formatMinutesLabel(45), '45 minutes');
    assert.equal(formatMinutesLabel(60), '1 hour');
    assert.equal(formatMinutesLabel(120), '2 hours');
    assert.equal(formatMinutesLabel(1440), '1 day');
    assert.equal(formatMinutesLabel(2880), '2 days');

    assert.match(
      formatLockReason({ kind: 'timeout', at: T0, duration: 'custom', customMinutes: 45 }),
      /45 minutes ran out/,
    );
    assert.match(
      formatLockReason({ kind: 'idle', at: T0, minutes: 10 }),
      /10 minutes of inactivity/,
    );
  });

  it('keeps custom deadline & minutes across SW restart and preserves PIN restart-lock default', async () => {
    const now = Date.now();
    const mock = createMockExt({ idlePerm: false });
    await seedUnlockedAccount(mock, now);

    const ctrl1 = createBackgroundController(mock.ext, undefined, { now: () => now });
    // Reject invalid custom minutes
    for (const bad of [0, 10081, 1.5, undefined]) {
      const badRes = await ctrl1.handleMessage({
        type: 'setStayDuration',
        stayDuration: 'custom',
        customLockMinutes: bad,
      });
      assert.equal(badRes.ok, false);
    }

    const beforeSet = Date.now();
    const okRes = await ctrl1.handleMessage({
      type: 'setStayDuration',
      stayDuration: 'custom',
      customLockMinutes: 25,
    });
    const afterSet = Date.now();
    assert.equal(okRes.ok, true);
    assert.equal(okRes.state?.stayDuration, 'custom');
    assert.equal(okRes.state?.customLockMinutes, 25);
    assert.ok(
      typeof okRes.state?.lockAt === 'number' &&
        okRes.state.lockAt >= beforeSet + 25 * 60 * 1000 &&
        okRes.state.lockAt <= afterSet + 25 * 60 * 1000,
    );
    const savedLockAt = okRes.state!.lockAt!;
    assert.equal(okRes.state?.pinLockOnRestart, true);

    // Simulate service worker restart (new controller, same storage).
    const ctrl2 = createBackgroundController(mock.ext, undefined, { now: () => now + 60_000 });
    const afterSw = await ctrl2.handleMessage({ type: 'getState' });
    assert.equal(afterSw.ok, true);
    assert.equal(afterSw.state?.screen, 'unlocked');
    assert.equal(afterSw.state?.stayDuration, 'custom');
    assert.equal(afterSw.state?.customLockMinutes, 25);
    assert.equal(afterSw.state?.lockAt, savedLockAt);

    // Expire custom deadline -> timeout reason preserves customMinutes.
    const expired = resolveSessionStatus({
      hasAccount: true,
      hasSessionKey: true,
      lockAt: now + 25 * 60 * 1000,
      stayDuration: 'custom',
      customLockMinutes: 25,
      storedLockReason: null,
      now: now + 25 * 60 * 1000 + 1,
    });
    assert.equal(expired.state, 'locked');
    assert.equal(expired.lockReason?.kind, 'timeout');
    if (expired.lockReason?.kind === 'timeout') {
      assert.equal(expired.lockReason.duration, 'custom');
      assert.equal(expired.lockReason.customMinutes, 25);
    }

    // Simulate full browser restart (session cleared) -> still locks with restart reason.
    await mock.ext.storage.session.clear();
    const afterRestart = await ctrl2.handleMessage({ type: 'getState' });
    assert.equal(afterRestart.state?.screen, 'locked');
    assert.equal(afterRestart.state?.lockReason?.kind, 'restart');
    assert.equal(afterRestart.state?.pinLockOnRestart, true);
  });

  it('locks on idle when enabled & permitted, and safely no-ops when idle permission is denied or unavailable', async () => {
    const now = Date.now();

    // Denied permission -> setIdleLock refuses without enabling.
    const deniedMock = createMockExt({ idlePerm: false });
    await seedUnlockedAccount(deniedMock, now);
    const deniedCtrl = createBackgroundController(deniedMock.ext, undefined, { now: () => now });
    const deniedRes = await deniedCtrl.handleMessage({
      type: 'setIdleLock',
      enabled: true,
      minutes: 10,
    });
    assert.equal(deniedRes.ok, false);
    await deniedCtrl.syncIdleWatcher();
    await deniedMock.emitIdle('idle');
    assert.equal((await deniedCtrl.handleMessage({ type: 'getState' })).state?.screen, 'unlocked');

    // Unavailable ext.idle API -> safe refusal.
    const noApiMock = createMockExt({ idlePerm: true, hasIdleApi: false });
    await seedUnlockedAccount(noApiMock, now);
    const noApiCtrl = createBackgroundController(noApiMock.ext, undefined, { now: () => now });
    const noApiRes = await noApiCtrl.handleMessage({
      type: 'setIdleLock',
      enabled: true,
      minutes: 10,
    });
    assert.equal(noApiRes.ok, false);

    // Permitted + enabled -> sets detection interval and locks on idle event (not on active).
    const okMock = createMockExt({ idlePerm: true, hasIdleApi: true });
    await seedUnlockedAccount(okMock, now);
    const okCtrl = createBackgroundController(okMock.ext, undefined, { now: () => now });
    const badMins = await okCtrl.handleMessage({ type: 'setIdleLock', enabled: true, minutes: 0 });
    assert.equal(badMins.ok, false);

    const enabledRes = await okCtrl.handleMessage({
      type: 'setIdleLock',
      enabled: true,
      minutes: 10,
    });
    assert.equal(enabledRes.ok, true);
    assert.equal(enabledRes.state?.idleLockEnabled, true);
    assert.equal(enabledRes.state?.idleLockMinutes, 10);
    assert.equal(okMock.getIdleInterval(), 600);

    await okMock.emitIdle('active');
    assert.equal((await okCtrl.handleMessage({ type: 'getState' })).state?.screen, 'unlocked');

    await okMock.emitIdle('idle');
    const lockedState = (await okCtrl.handleMessage({ type: 'getState' })).state;
    assert.equal(lockedState?.screen, 'locked');
    assert.equal(lockedState?.lockReason?.kind, 'idle');
    if (lockedState?.lockReason?.kind === 'idle') {
      assert.equal(lockedState.lockReason.minutes, 10);
    }

    // Revoking permission stops idle lock cleanly and clears persisted pref.
    await seedUnlockedAccount(okMock, now);
    await okMock.ext.storage.local.set({
      [LOCAL_PREFS]: { stayDuration: '12h', theme: null, idleLockEnabled: true, idleLockMinutes: 10 },
    });
    okMock.setIdlePerm(false);
    await new Promise((r) => setTimeout(r, 25));
    const afterRevoke = (await okCtrl.handleMessage({ type: 'getState' })).state;
    assert.equal(afterRevoke?.idleLockEnabled, false);
    const savedPrefs = (await okMock.ext.storage.local.get(LOCAL_PREFS))[LOCAL_PREFS] as
      | { idleLockEnabled?: boolean }
      | undefined;
    assert.equal(savedPrefs?.idleLockEnabled, false);
    await okMock.emitIdle('idle');
    assert.equal((await okCtrl.handleMessage({ type: 'getState' })).state?.screen, 'unlocked');
  });

  it('handles waking onStateChanged("idle") before async watcher warmup finishes', async () => {
    const now = Date.now();
    const wakeMock = createMockExt({ idlePerm: true, hasIdleApi: true });
    await seedUnlockedAccount(wakeMock, now);
    await wakeMock.ext.storage.local.set({
      [LOCAL_PREFS]: { stayDuration: '12h', theme: null, idleLockEnabled: true, idleLockMinutes: 15 },
    });

    // Delay permissions.contains so the waking idle event arrives while syncIdleWatcher is still awaiting.
    let releasePerm!: (granted: boolean) => void;
    const permPromise = new Promise<boolean>((resolve) => {
      releasePerm = resolve;
    });
    let permCalls = 0;
    const origContains = wakeMock.ext.permissions.contains.bind(wakeMock.ext.permissions);
    wakeMock.ext.permissions.contains = async (perms) => {
      permCalls++;
      if (permCalls <= 2) return permPromise;
      return origContains(perms);
    };

    const wakeCtrl = createBackgroundController(wakeMock.ext, undefined, { now: () => now });
    const warmPromise = wakeCtrl.syncIdleWatcher();
    // Emit waking 'idle' immediately before permissions.contains / storage warmup resolves.
    const emitPromise = wakeMock.emitIdle('idle');
    releasePerm(true);
    await Promise.all([warmPromise, emitPromise]);

    const state = (await wakeCtrl.handleMessage({ type: 'getState' })).state;
    assert.equal(state?.screen, 'locked');
    assert.equal(state?.lockReason?.kind, 'idle');
    if (state?.lockReason?.kind === 'idle') {
      assert.equal(state.lockReason.minutes, 15);
    }
  });

  it('gates getState().idleLockEnabled on live idle permission even without onRemoved', async () => {
    const now = Date.now();
    const mock = createMockExt({ idlePerm: true, hasIdleApi: true });
    await seedUnlockedAccount(mock, now);
    await mock.ext.storage.local.set({
      [LOCAL_PREFS]: { stayDuration: '12h', theme: null, idleLockEnabled: true, idleLockMinutes: 10 },
    });
    const ctrl = createBackgroundController(mock.ext, undefined, { now: () => now });
    assert.equal((await ctrl.handleMessage({ type: 'getState' })).state?.idleLockEnabled, true);

    // Simulate silent revocation where contains() returns false without firing onRemoved.
    mock.ext.permissions.contains = async () => false;
    assert.equal((await ctrl.handleMessage({ type: 'getState' })).state?.idleLockEnabled, false);
  });

  it('keeps #stay selector strictly in Settings (PR #60) and optional_permissions=[' + 'idle' + '] only', () => {
    const popupSrc = fs.readFileSync(path.join(ROOT, 'src', 'popup', 'index.ts'), 'utf8');
    const stayCalls = [...popupSrc.matchAll(/\$\{staySelect\(/g)];
    assert.equal(stayCalls.length, 1, 'staySelect must be rendered only once (in Settings)');
    assert.match(
      popupSrc,
      /<label class="g" for="idle-lock-enabled">Lock when idle<small>[\s\S]*?<\/label>/,
      '#idle-lock-enabled must have an explicit label',
    );
    const buildSrc = fs.readFileSync(path.join(ROOT, 'scripts', 'build.mjs'), 'utf8');
    assert.match(buildSrc, /optional_permissions:\s*\[[^\]]*'idle'[^\]]*\]/);
    assert.equal(/(?:^|[\s,{])permissions:\s*\[[^\]]*'idle'/.test(buildSrc), false, 'idle must not be required at install');
    void utf8ToBytes;
  });
});
