import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  bytesToBase64,
  concatBytes,
  randomBytes,
  toArrayBuffer,
  utf8ToBytes,
} from '../src/crypto/bytes.js';
import { cborEncode, xaesDerive, type CborValue } from '../src/crypto/cose.js';
import { encryptV1 } from '../src/crypto/enc-v1.js';
import { deriveMasterKey, hashMasterPassword, stretchMasterKey } from '../src/crypto/kdf.js';
import { isSharedCipher, SharedLoginError, SharedLogins } from '../src/crypto/org-keys.js';
import {
  checkCipherProtection,
  decryptVaultForCore,
  type RawCipher,
  type UnwrappedUserKey,
} from '../src/crypto/vault.js';
import { createBackgroundController } from '../src/background/controller.js';
import type { WebExtApi } from '../src/platform/ext.js';
import type { BgRequest, BgResponse } from '../src/types/messages.js';

const SERVER = 'https://vault.example.test';
const EMAIL = 'alice@example.test';
const PASSWORD = 'correct-horse-battery-staple';
const SHARED_PW = 'org-secret-pw-42';
const SHARED_HIDDEN = 'org-hidden-note-99';
const SHARED_TOTP = 'JBSWY3DPEHPK3PXP';
const KDF = { kdf: 0 as const, iterations: 600_000 };

const enc = (text: string, key: Uint8Array) => encryptV1(utf8ToBytes(text), key);

async function rsaPair() {
  const pair = await crypto.subtle.generateKey(
    {
      name: 'RSA-OAEP',
      modulusLength: 2048,
      publicExponent: Uint8Array.of(1, 0, 1),
      hash: 'SHA-1',
    },
    true,
    ['encrypt', 'decrypt'],
  );
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
  return { publicKey: pair.publicKey, pkcs8 };
}

async function wrapOrgKey(publicKey: CryptoKey, orgKey: Uint8Array): Promise<string> {
  const ct = await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, publicKey, toArrayBuffer(orgKey));
  return `4.${bytesToBase64(new Uint8Array(ct))}`;
}

async function makeV2UserKeyAndWrap() {
  const kid = randomBytes(16);
  const raw32 = randomBytes(32);
  const body = cborEncode(
    new Map<CborValue, CborValue>([
      [1, 4],
      [2, kid],
      [3, -70010],
      [4, [3, 4]],
      [-1, raw32],
    ]),
  );
  const pad = Math.max(65 - body.length, 1);
  const userKey: UnwrappedUserKey = { version: 2, rawKey: concatBytes(body, new Uint8Array(pad).fill(pad)) };
  return { userKey, kid, raw32 };
}

async function wrapV2PrivateKey(pkcs8: Uint8Array, kid: Uint8Array, raw32: Uint8Array): Promise<string> {
  const header = cborEncode(
    new Map<CborValue, CborValue>([[1, -70010], [3, 284], [4, kid]]),
  );
  const nonce = randomBytes(24);
  const [key, iv] = await xaesDerive(raw32, nonce, 'encrypt');
  const additionalData = toArrayBuffer(cborEncode(['Encrypt0', header, new Uint8Array()]));
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(iv), additionalData },
    key,
    toArrayBuffer(pkcs8),
  );
  const nonceHeader = new Map<CborValue, CborValue>([[5, nonce]]);
  return `7.${bytesToBase64(cborEncode([header, nonceHeader, new Uint8Array(ct)]))}`;
}

async function makeV1AccountData(email = EMAIL) {
  const masterKey = await deriveMasterKey(PASSWORD, email, KDF);
  const stretched = await stretchMasterKey(masterKey);
  const passwordHash = await hashMasterPassword(masterKey, PASSWORD);
  const rawUserKey = randomBytes(64);
  const wrappedUserKey = await encryptV1(rawUserKey, stretched);
  const userKey: UnwrappedUserKey = { version: 1, rawKey: rawUserKey };
  return { passwordHash, wrappedUserKey, userKey };
}

async function makeSharedLoginCipher(opts: {
  id: string;
  orgId: string;
  orgKey: Uint8Array;
  name: string;
  username: string;
  password: string;
  uri?: string;
  uriChecksum?: string;
  totp?: string;
  hiddenValue?: string;
  viewPassword?: boolean | null | unknown;
  reprompt?: number;
  type?: number;
}): Promise<RawCipher> {
  const itemKey = randomBytes(64);
  const wrappedItemKey = await encryptV1(itemKey, opts.orgKey);
  const uris = opts.uri
    ? [
        {
          uri: await enc(opts.uri, itemKey),
          match: 0,
          ...(opts.uriChecksum !== undefined ? { uriChecksum: opts.uriChecksum } : {}),
        },
      ]
    : [];
  const fields =
    opts.hiddenValue !== undefined
      ? [
          {
            name: await enc('PIN', itemKey),
            value: await enc(opts.hiddenValue, itemKey),
            type: 1,
          },
        ]
      : [];
  return {
    id: opts.id,
    type: opts.type ?? 1,
    organizationId: opts.orgId,
    key: wrappedItemKey,
    name: await enc(opts.name, itemKey),
    notes: await enc('shared notes', itemKey),
    fields,
    reprompt: opts.reprompt ?? 0,
    ...(opts.viewPassword !== undefined ? { viewPassword: opts.viewPassword as boolean | null } : {}),
    login: {
      username: await enc(opts.username, itemKey),
      password: await enc(opts.password, itemKey),
      ...(opts.totp ? { totp: await enc(opts.totp, itemKey) } : {}),
      uris,
    },
  };
}

async function makePersonalLoginCipher(
  id: string,
  userKey: Uint8Array,
  name: string,
  username: string,
  uri = 'https://personal.example.test',
): Promise<RawCipher> {
  const itemKey = randomBytes(64);
  const wrappedItemKey = await encryptV1(itemKey, userKey);
  return {
    id,
    type: 1,
    organizationId: null,
    key: wrappedItemKey,
    name: await enc(name, itemKey),
    login: {
      username: await enc(username, itemKey),
      password: await enc('personal-pw', itemKey),
      uris: [{ uri: await enc(uri, itemKey), match: 0 }],
    },
  };
}

function makeMockExt(sharedLocal?: Map<string, unknown>, sharedSession?: Map<string, unknown>) {
  const local = sharedLocal ?? new Map<string, unknown>();
  const session = sharedSession ?? new Map<string, unknown>();
  const messages: unknown[] = [];

  const makeArea = (map: Map<string, unknown>) => ({
    async get(keys?: string | string[] | Record<string, unknown> | null) {
      const out: Record<string, unknown> = {};
      if (keys === undefined || keys === null) {
        for (const [k, v] of map.entries()) out[k] = structuredClone(v);
        return out;
      }
      if (typeof keys === 'string') {
        if (map.has(keys)) out[keys] = structuredClone(map.get(keys));
        return out;
      }
      if (Array.isArray(keys)) {
        for (const k of keys) {
          if (map.has(k)) out[k] = structuredClone(map.get(k));
        }
        return out;
      }
      for (const [k, def] of Object.entries(keys)) {
        out[k] = map.has(k) ? structuredClone(map.get(k)) : def;
      }
      return out;
    },
    async set(items: Record<string, unknown>) {
      for (const [k, v] of Object.entries(items)) map.set(k, structuredClone(v));
    },
    async remove(keys: string | string[]) {
      const arr = Array.isArray(keys) ? keys : [keys];
      for (const k of arr) map.delete(k);
    },
    async clear() {
      map.clear();
    },
    async setAccessLevel() {},
  });

  const ext: WebExtApi = {
    storage: {
      local: makeArea(local),
      session: makeArea(session),
    },
    alarms: {
      create: async () => {},
      clear: async () => true,
      onAlarm: { addListener: () => {} },
    },
    runtime: {
      getURL: (p: string) => `chrome-extension://test/${p}`,
      sendMessage: async <T = unknown>(msg: unknown): Promise<T> => {
        messages.push(msg);
        return undefined as T;
      },
      getPlatformInfo: async () => ({ os: 'linux', arch: 'x86-64' }),
      onMessage: { addListener: () => {} },
      onStartup: { addListener: () => {} },
    },
    tabs: {
      query: async () => [],
    },
    permissions: {
      contains: async () => true,
      request: async () => true,
    },
  };

  return { ext, local, session, messages };
}

function makeFakeFetch(opts: {
  wrappedUserKey: string;
  getSync: () => { profile: Record<string, unknown>; ciphers: unknown[] };
}): typeof fetch {
  return async (input: string | URL | Request) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    if (url.endsWith('/api/accounts/prelogin') || url.endsWith('/identity/accounts/prelogin')) {
      return new Response(JSON.stringify({ kdf: KDF.kdf, kdfIterations: KDF.iterations }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    if (url.endsWith('/identity/connect/token')) {
      return new Response(
        JSON.stringify({
          access_token: 'tok-access-1',
          refresh_token: 'tok-refresh-1',
          Key: opts.wrappedUserKey,
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }
    if (url.endsWith('/api/sync')) {
      return new Response(JSON.stringify(opts.getSync()), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    return new Response('not found', { status: 404 });
  };
}

function assertNoSecretLeak(value: unknown, secrets: string[]) {
  const json = JSON.stringify(value) ?? '';
  for (const s of secrets) {
    assert.ok(!json.includes(s), `Unexpected secret leak in output/storage: ${s.slice(0, 6)}...`);
  }
}

describe('Point 2: isSharedCipher treats empty and odd organizationId as shared', () => {
  it('vault.ts decryptVaultForCore and checkCipherProtection never treat empty/odd organizationId as personal', async () => {
    const userKeyRaw = randomBytes(64);
    const userKey: UnwrappedUserKey = { version: 1, rawKey: userKeyRaw };
    const oddIds: unknown[] = ['', '   ', 123, {}, []];

    for (const oddId of oddIds) {
      const cipher = await makePersonalLoginCipher('odd-1', userKeyRaw, 'Trap Name', 'trap@example.test');
      (cipher as { organizationId?: unknown }).organizationId = oddId;

      assert.equal(isSharedCipher(cipher), true, `Expected isSharedCipher true for ${JSON.stringify(oddId)}`);
      const prot = checkCipherProtection(cipher);
      assert.equal(prot.ok, true);
      if (prot.ok) {
        assert.equal(prot.isShared, true, `checkCipherProtection must mark ${JSON.stringify(oddId)} as shared`);
      }

      const rows = await decryptVaultForCore([cipher], userKey, 1);
      assert.equal(rows.length, 1);
      assert.equal(rows[0]!.shared, true, `decryptVaultForCore must mark ${JSON.stringify(oddId)} as shared`);
      assert.equal(rows[0]!.failed, true, `decryptVaultForCore must NOT open ${JSON.stringify(oddId)} with personal key`);
      assert.notEqual(rows[0]!.name, 'Trap Name');
    }
  });
});

describe('Point 3: abort listener removed in close()', () => {
  it('SharedLogins.close() removes the abort listener it attached', async () => {
    const userKeyRaw = randomBytes(64);
    const userKey: UnwrappedUserKey = { version: 1, rawKey: userKeyRaw };
    const rsa = await rsaPair();
    const orgKey = randomBytes(64);
    const profile = {
      privateKey: await encryptV1(rsa.pkcs8, userKeyRaw),
      organizations: [
        {
          id: 'org-1',
          name: 'Acme',
          status: 2,
          enabled: true,
          key: await wrapOrgKey(rsa.publicKey, orgKey),
        },
      ],
    };

    const controller = new AbortController();
    let addCount = 0;
    let removeCount = 0;
    const origAdd = controller.signal.addEventListener.bind(controller.signal);
    const origRemove = controller.signal.removeEventListener.bind(controller.signal);
    controller.signal.addEventListener = (...args: Parameters<AbortSignal['addEventListener']>) => {
      addCount++;
      return origAdd(...args);
    };
    controller.signal.removeEventListener = (...args: Parameters<AbortSignal['removeEventListener']>) => {
      removeCount++;
      return origRemove(...args);
    };

    const shared = await SharedLogins.open(profile, userKey, controller.signal);
    assert.equal(addCount, 1);
    assert.equal(removeCount, 0);
    shared.close();
    assert.equal(removeCount, 1, 'close() must detach the abort listener');
  });
});

describe('Point 5: uriChecksum rule uses account version, not org key version', () => {
  it('V2 account opening a V1-keyed shared login rejects missing/empty uriChecksum', async () => {
    const { userKey, kid, raw32 } = await makeV2UserKeyAndWrap();
    const rsa = await rsaPair();
    const orgKey = randomBytes(64);
    const profile = {
      privateKey: await wrapV2PrivateKey(rsa.pkcs8, kid, raw32),
      organizations: [
        {
          id: 'org-v2',
          name: 'V2 Team',
          status: 2,
          enabled: true,
          key: await wrapOrgKey(rsa.publicKey, orgKey),
        },
      ],
    };

    const sharedCipher = await makeSharedLoginCipher({
      id: 'shared-v2-no-checksum',
      orgId: 'org-v2',
      orgKey,
      name: 'No Checksum',
      username: 'u@team.test',
      password: SHARED_PW,
      uri: 'https://team.example.test',
      // No uriChecksum!
      viewPassword: true,
    });

    const shared = await SharedLogins.open(profile, userKey, new AbortController().signal);
    const detail = await shared.detail(sharedCipher);
    assert.equal(detail.uris.length, 0, 'V2 account must reject shared login URI missing uriChecksum');
    assert.equal(detail.omittedUriCount, 1);
    shared.close();
  });
});

describe('Point 6: viewPassword strict handling + SECURITY.md honesty', () => {
  it('odd viewPassword values on shared items are rejected as unknown-protection', async () => {
    const userKeyRaw = randomBytes(64);
    const userKey: UnwrappedUserKey = { version: 1, rawKey: userKeyRaw };
    const rsa = await rsaPair();
    const orgKey = randomBytes(64);
    const profile = {
      privateKey: await encryptV1(rsa.pkcs8, userKeyRaw),
      organizations: [
        {
          id: 'org-1',
          name: 'Acme',
          status: 2,
          enabled: true,
          key: await wrapOrgKey(rsa.publicKey, orgKey),
        },
      ],
    };
    const cipher = await makeSharedLoginCipher({
      id: 'odd-vp',
      orgId: 'org-1',
      orgKey,
      name: 'Odd VP',
      username: 'u',
      password: SHARED_PW,
      viewPassword: 'true',
    });
    const shared = await SharedLogins.open(profile, userKey, new AbortController().signal);
    await assert.rejects(
      () => shared.value(cipher, { kind: 'password' }),
      (err: unknown) => err instanceof SharedLoginError && err.problem === 'unknown-protection',
    );
    shared.close();
  });

  it('SECURITY.md states honestly that only notchkey hides viewPassword: false values', () => {
    const sec = fs.readFileSync(path.resolve(process.cwd(), 'SECURITY.md'), 'utf8');
    assert.match(sec, /viewPassword|hide password|Hide passwords/i);
    assert.match(sec, /server still sends/i);
  });
});

describe('Points 1, 3, 4, 6, 7: Background controller shared logins integration', () => {
  it('opens, lists, details, copies, reveals, and computes 2FA for shared logins without leaking keys', async () => {
    const acct = await makeV1AccountData();
    const rsa = await rsaPair();
    const orgKey1 = randomBytes(64);
    const orgKey2 = randomBytes(64);
    const wrappedPrivateKey = await encryptV1(rsa.pkcs8, acct.userKey.rawKey);
    const wrappedOrg1 = await wrapOrgKey(rsa.publicKey, orgKey1);

    const personalCipher = await makePersonalLoginCipher('p-1', acct.userKey.rawKey, 'Personal Mail', 'me@example.test');
    const sharedOpen = await makeSharedLoginCipher({
      id: 's-open',
      orgId: 'org-good',
      orgKey: orgKey1,
      name: 'Team Prod',
      username: 'admin@team.test',
      password: SHARED_PW,
      uri: 'https://prod.team.test',
      totp: SHARED_TOTP,
      hiddenValue: SHARED_HIDDEN,
      viewPassword: true,
    });
    const sharedHidden = await makeSharedLoginCipher({
      id: 's-hidden',
      orgId: 'org-good',
      orgKey: orgKey1,
      name: 'Team Hidden',
      username: 'viewer@team.test',
      password: SHARED_PW,
      uri: 'https://hidden.team.test',
      totp: SHARED_TOTP,
      hiddenValue: SHARED_HIDDEN,
      viewPassword: false,
    });
    const sharedReprompt = await makeSharedLoginCipher({
      id: 's-reprompt',
      orgId: 'org-good',
      orgKey: orgKey1,
      name: 'Team Reprompt',
      username: 'boss@team.test',
      password: SHARED_PW,
      totp: SHARED_TOTP,
      viewPassword: true,
      reprompt: 1,
    });
    const sharedBrokenOrg = await makeSharedLoginCipher({
      id: 's-broken',
      orgId: 'org-bad',
      orgKey: orgKey2,
      name: 'Broken Secret',
      username: 'broken@bad.test',
      password: 'must-not-open-broken',
      viewPassword: true,
    });

    let syncState = {
      profile: {
        privateKey: wrappedPrivateKey,
        organizations: [
          { id: 'org-good', name: 'Acme Good', status: 2, enabled: true, key: wrappedOrg1 },
          { id: 'org-bad', name: 'Bad Org', status: 2, enabled: true, key: '9.not-valid' },
        ],
      },
      ciphers: [personalCipher, sharedOpen, sharedHidden, sharedReprompt, sharedBrokenOrg],
    };

    const local = new Map<string, unknown>();
    const session = new Map<string, unknown>();
    const { ext } = makeMockExt(local, session);
    const ctrl = createBackgroundController(
      ext,
      makeFakeFetch({ wrappedUserKey: acct.wrappedUserKey, getSync: () => syncState }),
    );

    const conn: BgResponse = await ctrl.handleMessage({
      type: 'connect',
      serverUrl: SERVER,
      email: EMAIL,
      masterPassword: PASSWORD,
      stayDuration: '4h',
    } as BgRequest);
    assert.equal(conn.ok, true, JSON.stringify(conn));
    const synced: BgResponse = await ctrl.handleMessage({ type: 'sync' });
    assert.equal(synced.ok, true, JSON.stringify(synced));
    if (!synced.ok) return;

    // Personal and good org open; bad org is closed with plain message
    const byId = new Map(synced.state.items.map((i) => [i.id, i]));
    assert.equal(byId.get('p-1')?.name, 'Personal Mail');
    assert.equal(byId.get('s-open')?.name, 'Team Prod');
    assert.equal(byId.get('s-open')?.shared, true);
    assert.equal(byId.get('s-open')?.organisation, 'Acme Good');
    assert.equal(byId.get('s-open')?.error, undefined);

    const brokenItem = byId.get('s-broken');
    assert.equal(brokenItem?.shared, true);
    assert.equal(brokenItem?.organisation, 'Bad Org');
    assert.equal(brokenItem?.sharedState, 'closed');
    assert.equal(brokenItem?.error, "Can't open shared logins from Bad Org. Try syncing.");
    assert.notEqual(brokenItem?.name, 'Broken Secret');

    // Detail carries organisation name
    const detail = await ctrl.handleItemMessage({ type: 'getItemDetail', itemId: 's-open' });
    assert.equal(detail.ok, true);
    if (detail.ok && 'detail' in detail) {
      assert.equal(detail.detail.organisation, 'Acme Good');
      assert.equal(detail.detail.username, 'admin@team.test');
    }

    // Reveal and copy work for viewPassword: true
    const rev = await ctrl.handleItemMessage({
      type: 'revealItemSecret',
      itemId: 's-open',
      target: { kind: 'password' },
    });
    assert.equal(rev.ok, true);
    if (rev.ok && 'value' in rev) assert.equal(rev.value, SHARED_PW);

    // viewPassword: false allows 2FA, refuses password & hidden field
    const totpHidden = await ctrl.handleItemMessage({ type: 'getItemTotp', itemId: 's-hidden' });
    assert.equal(totpHidden.ok, true);
    const pwHidden = await ctrl.handleItemMessage({
      type: 'revealItemSecret',
      itemId: 's-hidden',
      target: { kind: 'password' },
    });
    assert.equal(pwHidden.ok, false);
    if (!pwHidden.ok) assert.equal(pwHidden.reason, 'view_password_denied');
    const copyHiddenField = await ctrl.handleItemMessage({
      type: 'copyItemValue',
      itemId: 's-hidden',
      target: { kind: 'field', index: 0 },
    });
    assert.equal(copyHiddenField.ok, false);
    if (!copyHiddenField.ok) assert.equal(copyHiddenField.reason, 'view_password_denied');

    // Reprompt checked in background for shared login before password / 2FA leave it
    const repPw = await ctrl.handleItemMessage({
      type: 'revealItemSecret',
      itemId: 's-reprompt',
      target: { kind: 'password' },
    });
    assert.equal(repPw.ok, false);
    if (!repPw.ok) assert.equal(repPw.reason, 'reprompt_required');
    const repTotp = await ctrl.handleItemMessage({ type: 'getItemTotp', itemId: 's-reprompt' });
    assert.equal(repTotp.ok, false);
    if (!repTotp.ok) assert.equal(repTotp.reason, 'reprompt_required');

    const verified = await ctrl.handleItemMessage({
      type: 'verifyReprompt',
      itemId: 's-reprompt',
      masterPassword: PASSWORD,
    });
    assert.equal(verified.ok, true);
    const repPwAfter = await ctrl.handleItemMessage({
      type: 'copyItemValue',
      itemId: 's-reprompt',
      target: { kind: 'password' },
    });
    assert.equal(repPwAfter.ok, true);
    if (repPwAfter.ok && 'value' in repPwAfter) assert.equal(repPwAfter.value, SHARED_PW);

    // Record recent on shared login, then remove org on next sync -> gone everywhere
    await ctrl.handleItemMessage({ type: 'recordRecent', itemId: 's-open' });
    const withRecent = await ctrl.handleMessage({ type: 'getState' });
    assert.ok(withRecent.ok && withRecent.state.recentIds?.includes('s-open'));

    syncState = {
      profile: { privateKey: wrappedPrivateKey, organizations: [] },
      ciphers: [personalCipher],
    };
    const afterSync = await ctrl.handleMessage({ type: 'sync' });
    assert.equal(afterSync.ok, true);
    if (afterSync.ok) {
      assert.equal(afterSync.state.items.find((i) => i.id === 's-open'), undefined);
      assert.equal(afterSync.state.recentIds?.includes('s-open'), false);
    }

    // No unwrapped keys or plaintext secrets leaked into storage
    assertNoSecretLeak(Array.from(local.values()), [SHARED_PW, SHARED_HIDDEN, SHARED_TOTP]);
    assertNoSecretLeak(Array.from(session.values()), [SHARED_PW, SHARED_HIDDEN, SHARED_TOTP]);
    assertNoSecretLeak(synced.state, [SHARED_PW, SHARED_HIDDEN, SHARED_TOTP]);

    // Lock clears everything
    const locked = await ctrl.handleMessage({ type: 'lock' });
    assert.equal(locked.ok, true);
    const lockedDetail = await ctrl.handleItemMessage({ type: 'getItemDetail', itemId: 's-open' });
    assert.equal(lockedDetail.ok, false);
    if (!lockedDetail.ok) assert.equal(lockedDetail.reason, 'locked');
  });

  it('background wake-up re-opens shared logins from persisted wrapped profile', async () => {
    const acct = await makeV1AccountData();
    const rsa = await rsaPair();
    const orgKey = randomBytes(64);
    const sharedCipher = await makeSharedLoginCipher({
      id: 's-wake',
      orgId: 'org-wake',
      orgKey,
      name: 'Wake Login',
      username: 'wake@team.test',
      password: SHARED_PW,
      viewPassword: true,
    });
    const syncState = {
      profile: {
        privateKey: await encryptV1(rsa.pkcs8, acct.userKey.rawKey),
        organizations: [
          {
            id: 'org-wake',
            name: 'Wake Org',
            status: 2,
            enabled: true,
            key: await wrapOrgKey(rsa.publicKey, orgKey),
          },
        ],
      },
      ciphers: [sharedCipher],
    };

    const local = new Map<string, unknown>();
    const session = new Map<string, unknown>();
    const { ext: ext1 } = makeMockExt(local, session);
    const ctrl1 = createBackgroundController(
      ext1,
      makeFakeFetch({ wrappedUserKey: acct.wrappedUserKey, getSync: () => syncState }),
    );
    const conn = await ctrl1.handleMessage({
      type: 'connect',
      serverUrl: SERVER,
      email: EMAIL,
      masterPassword: PASSWORD,
      stayDuration: '4h',
    } as BgRequest);
    assert.equal(conn.ok, true, JSON.stringify(conn));
    const synced1 = await ctrl1.handleMessage({ type: 'sync' });
    assert.equal(synced1.ok, true, JSON.stringify(synced1));

    // Simulate service worker restart: brand new controller sharing local + session storage
    const { ext: ext2 } = makeMockExt(local, session);
    const ctrl2 = createBackgroundController(
      ext2,
      makeFakeFetch({ wrappedUserKey: acct.wrappedUserKey, getSync: () => syncState }),
    );
    const wakeDetail = await ctrl2.handleItemMessage({ type: 'getItemDetail', itemId: 's-wake' });
    assert.equal(wakeDetail.ok, true);
    if (wakeDetail.ok && 'detail' in wakeDetail) {
      assert.equal(wakeDetail.detail.organisation, 'Wake Org');
      assert.equal(wakeDetail.detail.name, 'Wake Login');
    }
  });
});
