import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createBackgroundController } from '../src/background/controller.js';
import {
  decryptRecentList,
  encryptRecentList,
  MAX_RECENT_ITEMS,
  pruneRecentEntries,
  recordRecentEntry,
} from '../src/background/recent.js';
import { deriveMasterKey, stretchMasterKey, hashMasterPassword } from '../src/crypto/kdf.js';
import { encryptV1 } from '../src/crypto/enc-v1.js';
import { utf8ToBytes } from '../src/crypto/bytes.js';
import { LOCAL_RECENT } from '../src/platform/storage-keys.js';
import { resolveHighlightIndex } from '../src/popup/home-helpers.js';
import type { WebExtApi } from '../src/platform/ext.js';
import type { BgCopyValueResponse } from '../src/types/messages.js';
import type { KdfParams } from '../src/types/vault.js';

const TEST_URL = 'https://vault.example.test';
const TEST_KDF: KdfParams = { kdf: 0, iterations: 600000 };
const TEST_PW = 'CopyRecent-Master-2026!';

function base32Encode(bytes: Uint8Array): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0;
  let value = 0;
  let out = '';
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += alphabet[(value << (5 - bits)) & 31];
  return out;
}

const RFC_BASE32_KEY = base32Encode(utf8ToBytes('12345678901234567890'));

function createMockExt(hooks?: { onLocalSet?: (items: Record<string, unknown>) => void | Promise<void> }) {
  const localData = new Map<string, unknown>();
  const sessionData = new Map<string, unknown>();
  const broadcastMessages: unknown[] = [];

  const api: WebExtApi = {
    runtime: {
      id: 'test-ext-id',
      getURL: (p: string) => `chrome-extension://test-ext-id/${p.replace(/^\//, '')}`,
      sendMessage: async (msg: unknown) => {
        broadcastMessages.push(msg);
        return undefined as never;
      },
      onMessage: { addListener: () => {} },
    },
    storage: {
      local: {
        get: async (keys?: string | string[] | null) => {
          if (keys === undefined || keys === null) return Object.fromEntries(localData);
          const list = Array.isArray(keys) ? keys : [keys];
          const out: Record<string, unknown> = {};
          for (const k of list) if (localData.has(k)) out[k] = localData.get(k);
          return out;
        },
        set: async (items: Record<string, unknown>) => {
          await hooks?.onLocalSet?.(items);
          for (const [k, v] of Object.entries(items)) localData.set(k, v);
        },
        remove: async (keys: string | string[]) => {
          for (const k of Array.isArray(keys) ? keys : [keys]) localData.delete(k);
        },
        clear: async () => {
          localData.clear();
        },
      },
      session: {
        get: async (keys?: string | string[] | null) => {
          if (keys === undefined || keys === null) return Object.fromEntries(sessionData);
          const list = Array.isArray(keys) ? keys : [keys];
          const out: Record<string, unknown> = {};
          for (const k of list) if (sessionData.has(k)) out[k] = sessionData.get(k);
          return out;
        },
        set: async (items: Record<string, unknown>) => {
          for (const [k, v] of Object.entries(items)) sessionData.set(k, v);
        },
        remove: async (keys: string | string[]) => {
          for (const k of Array.isArray(keys) ? keys : [keys]) sessionData.delete(k);
        },
        clear: async () => {
          sessionData.clear();
        },
      },
    },
    alarms: {
      create: async () => {},
      clear: async () => true,
      onAlarm: { addListener: () => {} },
    },
    tabs: {
      query: async () => [],
    },
    permissions: {
      contains: async () => true,
      request: async () => true,
    },
  };

  return { api, localData, sessionData, broadcastMessages };
}

async function makeV1Account(email: string, ciphersBuilder: (enc: (s: string) => Promise<string>) => Promise<unknown[]>) {
  const mk = await deriveMasterKey(TEST_PW, email, TEST_KDF);
  const stretched = await stretchMasterKey(mk);
  const authHash = await hashMasterPassword(mk, TEST_PW);
  const rawUserKey = crypto.getRandomValues(new Uint8Array(64));
  const wrappedUserKey = await encryptV1(rawUserKey, stretched);
  const enc = (s: string) => encryptV1(utf8ToBytes(s), rawUserKey);
  let ciphers = await ciphersBuilder(enc);

  const jsonHeaders = { 'content-type': 'application/json' };
  const fetchFn: typeof fetch = async (input) => {
    const url = String(input);
    if (url.endsWith('/identity/accounts/prelogin')) {
      return new Response(JSON.stringify({ kdf: TEST_KDF.kdf, kdfIterations: TEST_KDF.iterations }), { status: 200, headers: jsonHeaders });
    }
    if (url.endsWith('/identity/connect/token')) {
      return new Response(
        JSON.stringify({
          access_token: 'tok-1',
          refresh_token: 'ref-1',
          Key: wrappedUserKey,
          Kdf: TEST_KDF.kdf,
          KdfIterations: TEST_KDF.iterations,
        }),
        { status: 200, headers: jsonHeaders },
      );
    }
    if (url.endsWith('/api/sync')) {
      return new Response(JSON.stringify({ ciphers }), { status: 200, headers: jsonHeaders });
    }
    return new Response('not found', { status: 404 });
  };

  return {
    email,
    rawUserKey,
    authHash,
    fetchFn,
    setCiphers(next: unknown[]) {
      ciphers = next;
    },
  };
}

describe('Step 2d2 recent list encryption and helpers', () => {
  it('orders newest first, deduplicates, caps at 20, and prunes deleted IDs', () => {
    let list: Array<{ id: string; at: number }> = [];
    for (let i = 1; i <= 25; i++) {
      list = recordRecentEntry(list, `item-${i}`, i * 1000);
    }
    assert.equal(list.length, MAX_RECENT_ITEMS);
    assert.equal(list[0]?.id, 'item-25');
    assert.equal(list[19]?.id, 'item-6');

    // Re-using an existing item moves it to the top.
    list = recordRecentEntry(list, 'item-10', 99_000);
    assert.equal(list.length, MAX_RECENT_ITEMS);
    assert.equal(list[0]?.id, 'item-10');
    assert.equal(list.filter((e) => e.id === 'item-10').length, 1);

    const pruned = pruneRecentEntries(list, new Set(['item-10', 'item-25']));
    assert.deepEqual(pruned.map((e) => e.id), ['item-10', 'item-25']);
  });

  it('encrypts with vault key, hides item IDs on disk, and fails open to empty on wrong key or corruption', async () => {
    const keyA = { version: 1 as const, rawKey: crypto.getRandomValues(new Uint8Array(64)) };
    const keyB = { version: 2 as const, rawKey: crypto.getRandomValues(new Uint8Array(32)) };
    const bindingA = { serverUrl: TEST_URL, email: 'a@example.test', deviceId: 'dev-a' };
    const bindingB = { serverUrl: TEST_URL, email: 'b@example.test', deviceId: 'dev-b' };

    const entries = [
      { id: 'secret-login-id-1', at: 2000 },
      { id: 'secret-login-id-2', at: 1000 },
    ];
    const ct = await encryptRecentList(entries, keyA, bindingA);
    assert.equal(ct.includes('secret-login-id-1'), false, 'ciphertext must not expose item IDs');

    const decoded = await decryptRecentList(ct, keyA, bindingA);
    assert.deepEqual(decoded, entries);

    // Wrong key, wrong account binding, corrupted text, non-string -> empty, no error.
    assert.deepEqual(await decryptRecentList(ct, keyB, bindingA), []);
    assert.deepEqual(await decryptRecentList(ct, keyA, bindingB), []);
    assert.deepEqual(await decryptRecentList('v1.bad.data', keyA, bindingA), []);
    assert.deepEqual(await decryptRecentList(null, keyA, bindingA), []);
  });
});

describe('Step 2d2 copyItemValue, Recent tab persistence, shared org items, and sync broadcast', () => {
  it('copies exact values (V1 & V2), enforces reprompt & viewPassword, strips TOTP space, and records Recent', async () => {
    let now = 59_000; // RFC 6238 test vector time -> 94287082 (8 digits) or 287082 (6 digits)
    const exactPw = '  lead-and-trail \nżółć  ';
    const exactNotes = 'Line 1\n  Line 2 — مرحبا  ';
    const exactHidden = '  hidden-val-123  ';

    const acct = await makeV1Account('copy@example.test', async (enc) => {
      // Build V1 items + real shared org item (encrypted with random org key) + real damaged item
      const orgKey = crypto.getRandomValues(new Uint8Array(64));
      const encOrg = (s: string) => encryptV1(utf8ToBytes(s), orgKey);

      return [
        {
          id: 'login-normal',
          type: 1,
          name: await enc('Normal Site'),
          notes: await enc(exactNotes),
          login: {
            username: await enc('  user@normal.example  '),
            password: await enc(exactPw),
            totp: await enc(RFC_BASE32_KEY),
            uris: [{ uri: await enc('https://normal.example/login') }],
          },
          fields: [{ type: 1, name: await enc('PIN'), value: await enc(exactHidden) }],
        },
        {
          id: 'login-reprompt',
          type: 1,
          reprompt: 1,
          name: await enc('Protected Bank'),
          login: {
            username: await enc('banker@bank.example'),
            password: await enc('Bank-Secret-99!'),
            totp: await enc(RFC_BASE32_KEY),
            uris: [{ uri: await enc('https://bank.example') }],
          },
          fields: [{ type: 1, name: await enc('Code'), value: await enc('PIN-7777') }],
        },
        {
          id: 'login-viewpw-false',
          type: 1,
          viewPassword: false,
          name: await enc('Shared Readable'),
          login: {
            username: await enc('shared@team.example'),
            password: await enc('Never-Allowed-Pass!'),
            totp: await enc(RFC_BASE32_KEY),
            uris: [{ uri: await enc('https://team.example') }],
          },
          fields: [{ type: 1, name: await enc('Secret'), value: await enc('Never-Allowed-Field!') }],
        },
        {
          id: 'login-real-shared-org',
          type: 1,
          organizationId: 'org-real-99',
          name: await encOrg('Org Secret Name'),
          login: {
            username: await encOrg('org@corp.example'),
            password: await encOrg('OrgPass!'),
          },
        },
        {
          id: 'login-real-damaged',
          type: 1,
          name: '2.invalid|corrupted|mac',
          login: {},
        },
      ];
    });

    let failLocalSet = false;
    const mock = createMockExt({
      onLocalSet: () => {
        if (failLocalSet) throw new Error('ENOSPC');
      },
    });
    const ctrl = createBackgroundController(mock.api, acct.fetchFn, { now: () => now });

    const conn = await ctrl.handleMessage({
      type: 'connect',
      serverUrl: TEST_URL,
      email: acct.email,
      masterPassword: TEST_PW,
      stayDuration: '4h',
    });
    assert.equal(conn.ok, true);
    const synced = await ctrl.handleMessage({ type: 'sync' });
    assert.equal(synced.ok, true);
    assert.deepEqual(synced.state?.recentIds, []);

    // Verify shared org item vs real damaged item in list
    const sharedSummary = synced.state?.items.find((i) => i.id === 'login-real-shared-org');
    assert.equal(sharedSummary?.name, 'Shared item');
    assert.equal(sharedSummary?.shared, true);
    assert.equal(sharedSummary?.sharedState, 'closed');
    assert.equal(sharedSummary?.error, "Can't open shared logins. Try syncing.");

    const damagedSummary = synced.state?.items.find((i) => i.id === 'login-real-damaged');
    assert.equal(damagedSummary?.error, 'Can’t read this item');
    assert.equal(damagedSummary?.shared, undefined);

    const sharedDetail = await ctrl.handleItemMessage({ type: 'getItemDetail', itemId: 'login-real-shared-org' });
    assert.equal(sharedDetail.ok, false);
    if (!sharedDetail.ok) {
      assert.equal(sharedDetail.reason, 'shared_unsupported');
      assert.equal(sharedDetail.error, "Can't open shared logins. Try syncing.");
    }

    // Opening item detail alone must NOT record Recent
    const det = await ctrl.handleItemMessage({ type: 'getItemDetail', itemId: 'login-normal' });
    assert.equal(det.ok, true);
    const stAfterDetail = await ctrl.handleMessage({ type: 'getState' });
    assert.deepEqual(stAfterDetail.state?.recentIds, []);

    // Copy exact values from normal login
    const uRes = (await ctrl.handleItemMessage({ type: 'copyItemValue', itemId: 'login-normal', target: { kind: 'username' } })) as BgCopyValueResponse;
    assert.equal(uRes.ok, true);
    if (uRes.ok) assert.equal(uRes.value, '  user@normal.example  ');

    const pRes = (await ctrl.handleItemMessage({ type: 'copyItemValue', itemId: 'login-normal', target: { kind: 'password' } })) as BgCopyValueResponse;
    assert.equal(pRes.ok, true);
    if (pRes.ok) assert.equal(pRes.value, exactPw);

    const fRes = (await ctrl.handleItemMessage({ type: 'copyItemValue', itemId: 'login-normal', target: { kind: 'field', index: 0 } })) as BgCopyValueResponse;
    assert.equal(fRes.ok, true);
    if (fRes.ok) assert.equal(fRes.value, exactHidden);

    const uriRes = (await ctrl.handleItemMessage({ type: 'copyItemValue', itemId: 'login-normal', target: { kind: 'uri', index: 0 } })) as BgCopyValueResponse;
    assert.equal(uriRes.ok, true);
    if (uriRes.ok) assert.equal(uriRes.value, 'https://normal.example/login');

    const nRes = (await ctrl.handleItemMessage({ type: 'copyItemValue', itemId: 'login-normal', target: { kind: 'notes' } })) as BgCopyValueResponse;
    assert.equal(nRes.ok, true);
    if (nRes.ok) assert.equal(nRes.value, exactNotes);

    const totpRes = (await ctrl.handleItemMessage({ type: 'copyItemValue', itemId: 'login-normal', target: { kind: 'totp' } })) as BgCopyValueResponse;
    assert.equal(totpRes.ok, true);
    if (totpRes.ok) {
      assert.equal(totpRes.value, '287082', 'TOTP copy must have no space in the middle');
      assert.equal(totpRes.validUntil, 60_000);
    }

    // Advance clock to next 30s period -> must return NEW code, never old one
    now = 60_000;
    const totpNext = (await ctrl.handleItemMessage({ type: 'copyItemValue', itemId: 'login-normal', target: { kind: 'totp' } })) as BgCopyValueResponse;
    assert.equal(totpNext.ok, true);
    if (totpNext.ok) {
      assert.notEqual(totpNext.value, '287082');
      assert.equal(totpNext.validUntil, 90_000);
    }

    // Reprompt enforced on ALL copy targets before master-password verification
    for (const target of [
      { kind: 'username' as const },
      { kind: 'password' as const },
      { kind: 'totp' as const },
      { kind: 'field' as const, index: 0 },
      { kind: 'uri' as const, index: 0 },
      { kind: 'notes' as const },
    ]) {
      const blocked = (await ctrl.handleItemMessage({ type: 'copyItemValue', itemId: 'login-reprompt', target })) as BgCopyValueResponse;
      assert.equal(blocked.ok, false);
      if (!blocked.ok) assert.equal(blocked.reason, 'reprompt_required');
    }

    const ver = await ctrl.handleItemMessage({ type: 'verifyReprompt', itemId: 'login-reprompt', masterPassword: TEST_PW });
    assert.equal(ver.ok, true);
    const repUser = (await ctrl.handleItemMessage({ type: 'copyItemValue', itemId: 'login-reprompt', target: { kind: 'username' } })) as BgCopyValueResponse;
    assert.equal(repUser.ok, true);
    if (repUser.ok) assert.equal(repUser.value, 'banker@bank.example');
    const repPw = (await ctrl.handleItemMessage({ type: 'copyItemValue', itemId: 'login-reprompt', target: { kind: 'password' } })) as BgCopyValueResponse;
    assert.equal(repPw.ok, true);
    if (repPw.ok) assert.equal(repPw.value, 'Bank-Secret-99!');

    // viewPassword: false refuses password & hidden field, allows totp
    const vpPw = await ctrl.handleItemMessage({ type: 'copyItemValue', itemId: 'login-viewpw-false', target: { kind: 'password' } });
    assert.equal(vpPw.ok, false);
    if (!vpPw.ok) assert.equal(vpPw.reason, 'view_password_denied');
    const vpField = await ctrl.handleItemMessage({ type: 'copyItemValue', itemId: 'login-viewpw-false', target: { kind: 'field', index: 0 } });
    assert.equal(vpField.ok, false);
    if (!vpField.ok) assert.equal(vpField.reason, 'view_password_denied');
    const vpTotp = await ctrl.handleItemMessage({ type: 'copyItemValue', itemId: 'login-viewpw-false', target: { kind: 'totp' } });
    assert.equal(vpTotp.ok, true);

    // Record Recent after confirmed copies (mirroring popup calling recordRecent only after writeText resolves)
    now += 1000;
    await ctrl.handleItemMessage({ type: 'recordRecent', itemId: 'login-normal' });
    now += 1000;
    await ctrl.handleItemMessage({ type: 'recordRecent', itemId: 'login-reprompt' });
    now += 1000;
    await ctrl.handleItemMessage({ type: 'recordRecent', itemId: 'login-viewpw-false' });

    // Recent order: newest first (login-viewpw-false -> login-reprompt -> login-normal)
    const stRecent = await ctrl.handleMessage({ type: 'getState' });
    assert.deepEqual(stRecent.state?.recentIds, ['login-viewpw-false', 'login-reprompt', 'login-normal']);

    // Stored LOCAL_RECENT must be encrypted (no plaintext IDs)
    const storedRecent = String(mock.localData.get(LOCAL_RECENT) ?? '');
    assert.ok(storedRecent.startsWith('v1.'));
    assert.equal(storedRecent.includes('login-normal'), false);

    // Full disk must NOT block a copy
    failLocalSet = true;
    const fullDiskCopy = await ctrl.handleItemMessage({ type: 'copyItemValue', itemId: 'login-normal', target: { kind: 'password' } });
    assert.equal(fullDiskCopy.ok, true);
    failLocalSet = false;

    // Sync broadcasts stateChanged for other open popups
    mock.broadcastMessages.length = 0;
    const syncRes = await ctrl.handleMessage({ type: 'sync' });
    assert.equal(syncRes.ok, true);
    assert.ok(
      mock.broadcastMessages.some((m) => (m as { type?: string })?.type === 'stateChanged'),
      'handleSync must broadcast stateChanged so other open popups refresh',
    );

    // Lock clears recentIds from snapshot, unlock restores them
    await ctrl.handleMessage({ type: 'lock' });
    const lockedCopy = await ctrl.handleItemMessage({ type: 'copyItemValue', itemId: 'login-normal', target: { kind: 'password' } });
    assert.equal(lockedCopy.ok, false);
    if (!lockedCopy.ok) assert.equal(lockedCopy.reason, 'locked');

    const unlocked = await ctrl.handleMessage({
      type: 'unlock',
      masterPassword: TEST_PW,
      stayDuration: '4h',
    });
    assert.equal(unlocked.ok, true);
    assert.deepEqual(unlocked.state?.recentIds, ['login-viewpw-false', 'login-reprompt', 'login-normal']);

    // Sign out deletes LOCAL_RECENT
    await ctrl.handleMessage({ type: 'signOut' });
    assert.equal(mock.localData.has(LOCAL_RECENT), false);
  });

  it('copyItemValue and revealItemSecret never block on a stuck Recent save, and copy only records Recent via recordRecent', async () => {
    const acct = await makeV1Account('nonblock@example.test', async (enc) => [
      {
        id: 'nb-1',
        type: 1,
        name: await enc('Fast Copy'),
        login: {
          username: await enc('u@fast.example'),
          password: await enc('Fast-Secret-123!'),
          uris: [{ uri: await enc('https://fast.example') }],
        },
      },
      {
        id: 'nb-2',
        type: 1,
        name: await enc('Reveal Item'),
        login: {
          username: await enc('u2@fast.example'),
          password: await enc('Reveal-Secret-456!'),
          uris: [{ uri: await enc('https://reveal.example') }],
        },
      },
    ]);

    let releaseRecentWrite: (() => void) | null = null;
    const releaseHeld = () => {
      const fn = releaseRecentWrite;
      releaseRecentWrite = null;
      fn?.();
    };
    let holdNextRecentWrite = false;
    const mock = createMockExt({
      onLocalSet: (items) => {
        if (holdNextRecentWrite && LOCAL_RECENT in items) {
          holdNextRecentWrite = false;
          return new Promise<void>((resolve) => {
            releaseRecentWrite = resolve;
          });
        }
      },
    });
    const ctrl = createBackgroundController(mock.api, acct.fetchFn);
    await ctrl.handleMessage({
      type: 'connect',
      serverUrl: TEST_URL,
      email: acct.email,
      masterPassword: TEST_PW,
      stayDuration: '4h',
    });
    await ctrl.handleMessage({ type: 'sync' });

    // 1. copyItemValue must NOT record Recent on its own (popup records via recordRecent only after writeText succeeds)
    const cp = (await ctrl.handleItemMessage({
      type: 'copyItemValue',
      itemId: 'nb-1',
      target: { kind: 'password' },
    })) as BgCopyValueResponse;
    assert.equal(cp.ok, true);
    const stBeforeRecord = await ctrl.handleMessage({ type: 'getState' });
    assert.deepEqual(
      stBeforeRecord.state?.recentIds,
      [],
      'copyItemValue alone must not record Recent before popup confirms writeText worked',
    );

    try {
      // 2. recordRecent writes LOCAL_RECENT; while that write is stuck, another revealItemSecret must NOT block on it
      const waitForHeldWrite = async (label: string) => {
        const deadline = Date.now() + 2000;
        while (releaseRecentWrite === null && Date.now() < deadline) {
          await new Promise((r) => setTimeout(r, 10));
        }
        assert.ok(releaseRecentWrite !== null, `expected ${label} to reach storage.local.set within 2s`);
      };

      holdNextRecentWrite = true;
      const recPromise = ctrl.handleItemMessage({ type: 'recordRecent', itemId: 'nb-1' });
      await waitForHeldWrite('recordRecent');

      // Release the stuck write and check revealItemSecret does NOT wait for its own Recent save
      releaseHeld();
      await recPromise;

      holdNextRecentWrite = true;
      const revealRace = await Promise.race([
        ctrl.handleItemMessage({
          type: 'revealItemSecret',
          itemId: 'nb-2',
          target: { kind: 'password' },
        }),
        new Promise<'timeout'>((r) => setTimeout(() => r('timeout'), 300)),
      ]);
      assert.notEqual(revealRace, 'timeout', 'revealItemSecret must not wait for Recent save before returning');
      assert.equal(typeof revealRace === 'object' && revealRace.ok, true);

      await waitForHeldWrite('revealItemSecret Recent save');
      releaseHeld();
      const deadline = Date.now() + 2000;
      let stAfter = await ctrl.handleMessage({ type: 'getState' });
      while (stAfter.state?.recentIds?.[0] !== 'nb-2' && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 10));
        stAfter = await ctrl.handleMessage({ type: 'getState' });
      }
      assert.deepEqual(stAfter.state?.recentIds, ['nb-2', 'nb-1']);
    } finally {
      releaseHeld();
    }
  });

  it('URI copy uses the same trimmed and checksum-filtered list as detail view', async () => {
    const acct = await makeV1Account('uri-drift@example.test', async (enc) => [
      {
        id: 'uri-1',
        type: 1,
        name: await enc('URI Drift'),
        login: {
          username: await enc('u@drift.example'),
          uris: [
            { uri: await enc('   ') },
            { uri: await enc('https://bad-checksum.example'), uriChecksum: await enc('wrong-checksum') },
            { uri: await enc('  https://real.example/path  ') },
          ],
        },
      },
    ]);
    const mock = createMockExt();
    const ctrl = createBackgroundController(mock.api, acct.fetchFn);
    await ctrl.handleMessage({
      type: 'connect',
      serverUrl: TEST_URL,
      email: acct.email,
      masterPassword: TEST_PW,
      stayDuration: '4h',
    });
    await ctrl.handleMessage({ type: 'sync' });

    const det = await ctrl.handleItemMessage({ type: 'getItemDetail', itemId: 'uri-1' });
    assert.equal(det.ok, true);
    if (det.ok && 'detail' in det) {
      assert.equal(det.detail.uris.length, 1);
      assert.equal(det.detail.uris[0]?.uri, 'https://real.example/path');
    }

    const copied = (await ctrl.handleItemMessage({
      type: 'copyItemValue',
      itemId: 'uri-1',
      target: { kind: 'uri', index: 0 },
    })) as BgCopyValueResponse;
    assert.equal(copied.ok, true);
    if (copied.ok) {
      assert.equal(copied.value, 'https://real.example/path', 'copy uri index 0 must match displayed uri index 0');
    }
  });

  it('sync ending session broadcasts plain stateChanged; unlocked sync echoes syncOriginId', async () => {
    let failAuth = false;
    const acct = await makeV1Account('sync-ev@example.test', async (enc) => [
      {
        id: 'se-1',
        type: 1,
        name: await enc('Sync Ev'),
        login: { username: await enc('u@se.example') },
      },
    ]);
    const fetchFn: typeof fetch = async (input, init) => {
      if (failAuth && String(input).endsWith('/api/sync')) {
        return new Response(JSON.stringify({ message: 'unauthorized' }), {
          status: 401,
          headers: { 'content-type': 'application/json' },
        });
      }
      if (failAuth && String(input).endsWith('/identity/connect/token')) {
        return new Response(JSON.stringify({ error: 'invalid_grant' }), {
          status: 400,
          headers: { 'content-type': 'application/json' },
        });
      }
      return acct.fetchFn(input, init);
    };
    const mock = createMockExt();
    const ctrl = createBackgroundController(mock.api, fetchFn);
    await ctrl.handleMessage({
      type: 'connect',
      serverUrl: TEST_URL,
      email: acct.email,
      masterPassword: TEST_PW,
      stayDuration: '4h',
    });
    mock.broadcastMessages.length = 0;

    // Unlocked sync with originId echoes originId and source: 'sync'
    await ctrl.handleMessage({ type: 'sync', syncOriginId: 'popup-A' } as never);
    const syncMsg = mock.broadcastMessages.find((m) => (m as { type?: string })?.type === 'stateChanged') as
      | { type?: string; source?: string; originId?: string }
      | undefined;
    assert.equal(syncMsg?.source, 'sync');
    assert.equal(syncMsg?.originId, 'popup-A');

    // Sync that ends session must broadcast plain stateChanged (no source: 'sync')
    mock.broadcastMessages.length = 0;
    failAuth = true;
    const ended = await ctrl.handleMessage({ type: 'sync', syncOriginId: 'popup-A' } as never);
    assert.equal(ended.ok, false);
    const endMsg = mock.broadcastMessages.find((m) => (m as { type?: string })?.type === 'stateChanged') as
      | { type?: string; source?: string }
      | undefined;
    assert.ok(endMsg, 'session_ended sync must broadcast stateChanged');
    assert.equal(endMsg?.source, undefined, 'session_ended broadcast must be plain stateChanged without source: sync');
  });

  it('failed Recent write does not mark storage damaged; connecting a new account clears leftover Recent data; shared organization items are detected before decrypt', async () => {
    const acct = await makeV1Account('org-shared@example.test', async (enc) => [
      {
        id: 'org-encrypted-with-user-key',
        type: 1,
        organizationId: 'org-99',
        name: await enc('Should Not Decrypt As Personal'),
        login: { username: await enc('u@org.example') },
      },
      {
        id: 'personal-1',
        type: 1,
        name: await enc('Personal'),
        login: { username: await enc('me@p.example') },
      },
    ]);
    let failRecentSet = false;
    const mock = createMockExt({
      onLocalSet: (items) => {
        if (failRecentSet && LOCAL_RECENT in items) throw new Error('ENOSPC');
      },
    });
    const ctrl = createBackgroundController(mock.api, acct.fetchFn);
    await ctrl.handleMessage({
      type: 'connect',
      serverUrl: TEST_URL,
      email: acct.email,
      masterPassword: TEST_PW,
      stayDuration: '4h',
    });
    const synced = await ctrl.handleMessage({ type: 'sync' });
    assert.equal(synced.ok, true);

    // Organization items are marked shared before decrypt even if encrypted with userKey
    const orgItem = synced.state?.items.find((i) => i.id === 'org-encrypted-with-user-key');
    assert.equal(orgItem?.shared, true, 'item with organizationId must be marked shared before decrypt');
    assert.equal(orgItem?.name, 'Shared item');

    // Failed Recent save must not throw or poison subsequent writes
    failRecentSet = true;
    const recRes = await ctrl.handleItemMessage({ type: 'recordRecent', itemId: 'personal-1' });
    assert.equal(recRes.ok, true);
    failRecentSet = false;

    // Record successfully, then remove account (simulating leftover Recent) and connect a second account
    await ctrl.handleItemMessage({ type: 'recordRecent', itemId: 'personal-1' });
    assert.equal(mock.localData.has(LOCAL_RECENT), true);

    mock.localData.delete('account');
    const acct2 = await makeV1Account('second-acct@example.test', async (enc) => [
      { id: 'p2', type: 1, name: await enc('Two'), login: { username: await enc('u2@p.example') } },
    ]);
    const ctrl2 = createBackgroundController(mock.api, acct2.fetchFn);
    const conn2 = await ctrl2.handleMessage({
      type: 'connect',
      serverUrl: TEST_URL,
      email: acct2.email,
      masterPassword: TEST_PW,
      stayDuration: '4h',
    });
    assert.equal(conn2.ok, true);
    assert.equal(conn2.state?.email, acct2.email);
    assert.equal(mock.localData.has(LOCAL_RECENT), false, 'connecting a new account must remove leftover LOCAL_RECENT');
  });

  it('recordRecent ignores ids over 128 chars, unknown ids, and non-login items without evicting real logins', async () => {
    const acct = await makeV1Account('recent-guard@example.test', async (enc) => {
      const list: unknown[] = [];
      for (let i = 1; i <= 20; i++) {
        list.push({
          id: `real-${i}`,
          type: 1,
          name: await enc(`Real ${i}`),
          login: { username: await enc(`u${i}@real.example`), password: await enc(`pw-${i}`) },
        });
      }
      list.push({
        id: 'note-1',
        type: 2,
        name: await enc('Secure Note'),
        notes: await enc('not a login'),
      });
      return list;
    });
    const mock = createMockExt();
    const ctrl = createBackgroundController(mock.api, acct.fetchFn);
    await ctrl.handleMessage({
      type: 'connect',
      serverUrl: TEST_URL,
      email: acct.email,
      masterPassword: TEST_PW,
      stayDuration: '4h',
    });
    await ctrl.handleMessage({ type: 'sync' });

    for (let i = 1; i <= 20; i++) {
      await ctrl.handleItemMessage({ type: 'recordRecent', itemId: `real-${i}` });
    }
    const before = (await ctrl.handleMessage({ type: 'getState' })).state?.recentIds ?? [];
    assert.equal(before.length, 20);
    assert.equal(before[0], 'real-20');
    assert.equal(before[19], 'real-1');

    // Attempt to inject unknown id, >128-char id, and non-login id
    await ctrl.handleItemMessage({ type: 'recordRecent', itemId: 'unknown-ghost-id' });
    await ctrl.handleItemMessage({ type: 'recordRecent', itemId: 'x'.repeat(129) });
    await ctrl.handleItemMessage({ type: 'recordRecent', itemId: 'note-1' });

    const after = (await ctrl.handleMessage({ type: 'getState' })).state?.recentIds ?? [];
    assert.deepEqual(after, before, 'unknown, overlong, and non-login ids must not enter Recent or evict real logins');
  });

  it('deleted login returns a distinct reason and message from an empty value', async () => {
    const acct = await makeV1Account('deleted-vs-empty@example.test', async (enc) => [
      {
        id: 'empty-pw-login',
        type: 1,
        name: await enc('No Password Login'),
        login: { username: await enc('u@empty.example') },
      },
    ]);
    const mock = createMockExt();
    const ctrl = createBackgroundController(mock.api, acct.fetchFn);
    await ctrl.handleMessage({
      type: 'connect',
      serverUrl: TEST_URL,
      email: acct.email,
      masterPassword: TEST_PW,
      stayDuration: '4h',
    });
    await ctrl.handleMessage({ type: 'sync' });

    const emptyRes = (await ctrl.handleItemMessage({
      type: 'copyItemValue',
      itemId: 'empty-pw-login',
      target: { kind: 'password' },
    })) as BgCopyValueResponse;
    assert.equal(emptyRes.ok, false);

    const deletedRes = (await ctrl.handleItemMessage({
      type: 'copyItemValue',
      itemId: 'deleted-login-id',
      target: { kind: 'password' },
    })) as BgCopyValueResponse;
    assert.equal(deletedRes.ok, false);

    if (!emptyRes.ok && !deletedRes.ok) {
      assert.notEqual(deletedRes.reason, emptyRes.reason, 'deleted login must have a distinct reason from empty value');
      assert.equal(deletedRes.error, 'This login is no longer in your vault.');
    }
  });

  it('resolveHighlightIndex follows site, list, and search highlights by id across removals, inserts, and reorders', () => {
    // 1. Chosen site login removed -> cur resets to -1 so first site login owns highlight, Copy, and Enter
    assert.deepEqual(
      resolveHighlightIndex({ section: 'site', itemId: 'b' }, ['a', 'c'], ['x', 'y']),
      { cur: -1, target: null },
    );

    // 2. Login added above chosen site login -> cur moves to new index
    assert.deepEqual(
      resolveHighlightIndex({ section: 'site', itemId: 'b' }, ['new', 'a', 'b', 'c'], ['x', 'y']),
      { cur: 2, target: { section: 'site', itemId: 'b' } },
    );

    // 3. Site logins reordered -> cur follows itemId
    assert.deepEqual(
      resolveHighlightIndex({ section: 'site', itemId: 'b' }, ['c', 'a', 'b'], ['x', 'y']),
      { cur: 2, target: { section: 'site', itemId: 'b' } },
    );

    // 4. List row highlighted while site count changes (even when same itemId exists in site section)
    assert.deepEqual(
      resolveHighlightIndex({ section: 'list', itemId: 'b' }, ['a', 'b', 'c'], ['x', 'b', 'y']),
      { cur: 4, target: { section: 'list', itemId: 'b' } },
    );
    assert.deepEqual(
      resolveHighlightIndex({ section: 'list', itemId: 'b' }, ['a'], ['x', 'b', 'y']),
      { cur: 2, target: { section: 'list', itemId: 'b' } },
    );

    // 5. Sync during search keeps highlight on same result, or falls back to 0 if removed
    assert.deepEqual(
      resolveHighlightIndex({ section: 'list', itemId: 'r2' }, ['a'], ['r0', 'r1', 'r2'], { searching: true }),
      { cur: 2, target: { section: 'list', itemId: 'r2' } },
    );
    assert.deepEqual(
      resolveHighlightIndex({ section: 'list', itemId: 'r2' }, ['a'], ['r0', 'r1'], { searching: true }),
      { cur: 0, target: { section: 'list', itemId: 'r0' } },
    );
  });
});
