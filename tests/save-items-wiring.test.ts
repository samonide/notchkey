import assert from 'node:assert/strict';
import fs from 'node:fs';
import { describe, it } from 'node:test';
import { createBackgroundController } from '../src/background/controller.js';
import { bytesToBase64, randomBytes, utf8ToBytes } from '../src/crypto/bytes.js';
import { decryptV1String, encryptV1 } from '../src/crypto/enc-v1.js';
import { deriveMasterKey, stretchMasterKey } from '../src/crypto/kdf.js';
import { unwrapCipherKey, type UnwrappedUserKey } from '../src/crypto/vault.js';
import { LOCAL_ACCOUNT, LOCAL_SYNC_CACHE } from '../src/platform/storage-keys.js';
import type { TabInfo, WebExtApi } from '../src/platform/ext.js';
import type { BgSaveItemsRequest } from '../src/types/messages.js';
import type { StoredAccount } from '../src/types/vault.js';
import { makeV2UserKey } from './v2-account-keys.js';

const BASE = 'https://vault.example.test';
const TOKEN = 'save-items-token-abc';
const TEST_CARD_LUHN_OK = '4242424242424242';
const TEST_CARD_LUHN_BAD = '4242424242424241';
const TEST_CVV = '739';
const TEST_SSN = '123-45-6789';

const jsonRes = (data: unknown, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json' },
  });

function createMockExt(opts?: {
  tabs?: TabInfo[];
  onSendMessage?: (tabId: number, msg: unknown, options?: { frameId?: number }) => void;
}) {
  const local = new Map<string, unknown>();
  const session = new Map<string, unknown>();
  const tabList = opts?.tabs ?? [{ id: 7, url: 'https://checkout.example.test/pay', active: true }];
  const makeStore = (map: Map<string, unknown>) => ({
    async get(keys?: string | string[] | null) {
      const out: Record<string, unknown> = {};
      if (keys == null) {
        for (const [k, v] of map) out[k] = structuredClone(v);
      } else {
        for (const k of Array.isArray(keys) ? keys : [keys]) {
          if (map.has(k)) out[k] = structuredClone(map.get(k));
        }
      }
      return out;
    },
    async set(items: Record<string, unknown>) {
      for (const [k, v] of Object.entries(items)) map.set(k, structuredClone(v));
    },
    async remove(keys: string | string[]) {
      for (const k of Array.isArray(keys) ? keys : [keys]) map.delete(k);
    },
    async clear() {
      map.clear();
    },
  });

  const tabsApi = {
    async query() {
      return tabList;
    },
    async get(tabId: number) {
      const found = tabList.find((t) => t.id === tabId);
      if (!found) throw new Error('no tab');
      return found;
    },
    async sendMessage(tabId: number, msg: unknown, options?: { frameId?: number }) {
      opts?.onSendMessage?.(tabId, msg, options);
      return { ok: true };
    },
  };

  const ext: WebExtApi = {
    storage: { local: makeStore(local), session: makeStore(session) },
    alarms: { create() {}, async clear() { return true; }, onAlarm: { addListener() {} } },
    permissions: { async contains() { return false; }, async request() { return false; } },
    tabs: tabsApi as unknown as WebExtApi['tabs'],
    runtime: {
      id: 'mock-ext-id',
      getURL: (p) => `chrome-extension://mock-ext-id/${p}`,
      async sendMessage<T = unknown>() { return undefined as T; },
      onMessage: { addListener() {} },
    },
  };
  return { ext, local, session };
}

async function seedUnlockedVault(
  mock: ReturnType<typeof createMockExt>,
  now: number,
  opts?: {
    userKey?: UnwrappedUserKey;
    accessToken?: string | null;
    ciphers?: Array<Record<string, unknown>>;
  },
) {
  const userKey: UnwrappedUserKey = opts?.userKey ?? { version: 1, rawKey: randomBytes(64) };
  const account: StoredAccount = {
    serverUrl: BASE,
    email: 'owner@example.test',
    kdf: { kdf: 0, iterations: 600_000 },
    wrappedUserKey: 'mock-wrapped',
    deviceId: 'dev-1',
    encryptedRefreshToken: null,
  };
  await mock.ext.storage.local.set({
    [LOCAL_ACCOUNT]: account,
    [LOCAL_SYNC_CACHE]: {
      syncedAt: now,
      ciphers: opts?.ciphers ?? [],
    },
  });
  await mock.ext.storage.session.set({
    userKeyB64: bytesToBase64(userKey.rawKey),
    userKeyVersion: userKey.version,
    accessToken: opts?.accessToken === undefined ? TOKEN : opts.accessToken,
    lockAt: now + 60_000,
    stayDuration: '12h',
  });
  return { userKey };
}

describe('save-items CRUD and click-only card/identity fill wiring', () => {
  it('registers all 4 routes behind isAllowedSender in src/background/index.ts', () => {
    const src = fs.readFileSync('src/background/index.ts', 'utf8');
    for (const type of ['vaultCreateItem', 'vaultEditItem', 'fillCardItem', 'fillIdentityItem']) {
      assert.ok(src.includes(`'${type}'`), `Missing ${type} in background/index.ts`);
    }
    const guardIdx = src.indexOf('isAllowedSender(sender,');
    const dispatchIdx = src.indexOf('SAVE_ITEMS_REQUEST_TYPES.has(req.type)');
    assert.ok(guardIdx > 0 && dispatchIdx > guardIdx);
  });

  it('fails closed with locked on all 4 routes when vault is locked', async () => {
    let fetchCalls = 0;
    let tabSends = 0;
    const mock = createMockExt({
      onSendMessage: () => {
        tabSends++;
      },
    });
    const ctrl = createBackgroundController(
      mock.ext,
      (async () => {
        fetchCalls++;
        return jsonRes({});
      }) as typeof fetch,
    );

    const requests: BgSaveItemsRequest[] = [
      { type: 'vaultCreateItem', kind: 'note', draft: { name: 'Secret Note', notes: 'hi' } },
      { type: 'vaultEditItem', itemId: 'n1', kind: 'note', draft: { name: 'Updated' } },
      { type: 'fillCardItem', itemId: 'card-1' },
      { type: 'fillIdentityItem', itemId: 'id-1' },
    ];
    for (const req of requests) {
      const res = await ctrl.handleSaveItemsMessage(req);
      assert.equal(res.ok, false);
      if (!res.ok) assert.equal(res.code, 'locked');
    }
    assert.equal(fetchCalls, 0);
    assert.equal(tabSends, 0);
  });

  it('creates and edits Secure Note, Card (incl. Luhn warning), and Identity preserving unknown fields', async () => {
    const now = Date.now();
    for (const userKey of [
      { version: 1 as const, rawKey: randomBytes(64) },
      { version: 2 as const, rawKey: makeV2UserKey() },
    ]) {
      const mock = createMockExt();
      await seedUnlockedVault(mock, now, { userKey });

      const posted: Array<Record<string, unknown>> = [];
      const puts: Array<{ id: string; body: Record<string, unknown> }> = [];
      const existingById = new Map<string, Record<string, unknown>>();

      const ctrl = createBackgroundController(
        mock.ext,
        (async (input, init) => {
          const url = String(input);
          const method = init?.method ?? 'GET';
          if (url.endsWith('/api/sync')) return jsonRes({ ciphers: [], profile: {} });
          if (url.endsWith('/api/ciphers') && method === 'POST') {
            const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
            posted.push(body);
            const id = `created-${posted.length}`;
            existingById.set(id, { ...body, id });
            return jsonRes({ id });
          }
          const m = /\/api\/ciphers\/([^/]+)$/.exec(url);
          if (m && method === 'GET') {
            const found = existingById.get(decodeURIComponent(m[1]!));
            return found ? jsonRes(found) : jsonRes({}, 404);
          }
          if (m && method === 'PUT') {
            const id = decodeURIComponent(m[1]!);
            const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
            puts.push({ id, body });
            existingById.set(id, body);
            return jsonRes({ id });
          }
          return jsonRes({}, 404);
        }) as typeof fetch,
        { now: () => now },
      );

      // 1) Secure Note create
      const noteRes = await ctrl.handleSaveItemsMessage({
        type: 'vaultCreateItem',
        kind: 'note',
        draft: { name: 'Recovery Note', notes: 'TopSecretNoteBody!', secureNoteType: 0 },
      });
      assert.deepEqual(noteRes, { ok: true, id: 'created-1' });
      const rawNote = posted[0]!;
      assert.equal(rawNote.type, 2);
      assert.ok(String(rawNote.key).startsWith(userKey.version === 2 ? '7.' : '2.'));
      assert.equal(JSON.stringify(rawNote).includes('TopSecretNoteBody!'), false);
      const noteKey = await unwrapCipherKey(String(rawNote.key), userKey);
      assert.equal(await decryptV1String(String(rawNote.notes), noteKey), 'TopSecretNoteBody!');

      // 2) Card create with Luhn warning + October "10" preserved
      const cardRes = await ctrl.handleSaveItemsMessage({
        type: 'vaultCreateItem',
        kind: 'card',
        draft: {
          name: 'Corporate Visa',
          cardholderName: 'Ada Lovelace',
          brand: 'Visa',
          number: TEST_CARD_LUHN_BAD,
          expMonth: '10',
          expYear: '29',
          code: TEST_CVV,
        },
      });
      assert.deepEqual(cardRes, { ok: true, id: 'created-2', warnings: ['luhn_check_failed'] });
      assert.equal(JSON.stringify(cardRes).includes(TEST_CARD_LUHN_BAD), false);
      assert.equal(JSON.stringify(cardRes).includes(TEST_CVV), false);
      const rawCard = posted[1]!;
      assert.equal(rawCard.type, 3);
      const cardKey = await unwrapCipherKey(String(rawCard.key), userKey);
      const cardObj = rawCard.card as Record<string, string>;
      assert.equal(await decryptV1String(cardObj.number!, cardKey), TEST_CARD_LUHN_BAD);
      assert.equal(await decryptV1String(cardObj.expMonth!, cardKey), '10');
      assert.equal(await decryptV1String(cardObj.expYear!, cardKey), '2029');
      assert.equal(await decryptV1String(cardObj.code!, cardKey), TEST_CVV);

      // 3) Identity create
      const idRes = await ctrl.handleSaveItemsMessage({
        type: 'vaultCreateItem',
        kind: 'identity',
        draft: {
          name: 'Personal Profile',
          firstName: 'Ada',
          lastName: 'Lovelace',
          email: 'ada@example.test',
          ssn: TEST_SSN,
        },
      });
      assert.deepEqual(idRes, { ok: true, id: 'created-3' });
      const rawId = posted[2]!;
      assert.equal(rawId.type, 4);
      assert.equal(JSON.stringify(rawId).includes(TEST_SSN), false);
      const idKey = await unwrapCipherKey(String(rawId.key), userKey);
      assert.equal(
        await decryptV1String((rawId.identity as Record<string, string>).ssn!, idKey),
        TEST_SSN,
      );

      // Validation errors never echo secrets.
      const badCvv = await ctrl.handleSaveItemsMessage({
        type: 'vaultCreateItem',
        kind: 'card',
        draft: { name: 'Bad Card', number: TEST_CARD_LUHN_OK, code: '12' },
      });
      assert.equal(badCvv.ok, false);
      if (!badCvv.ok) assert.equal(badCvv.code, 'invalid_cvv');
      assert.equal(JSON.stringify(badCvv).includes(TEST_CARD_LUHN_OK), false);

      // Edit preserves unknown fields, attachments, fido2Credentials, and untouched encrypted fields.
      const storedCard = existingById.get('created-2')!;
      storedCard.unknownExtra = { keep: true };
      storedCard.attachments = [{ id: 'att-card' }];
      storedCard.fields = [{ type: 1, name: 'enc-n', value: 'enc-v' }];
      const editRes = await ctrl.handleSaveItemsMessage({
        type: 'vaultEditItem',
        itemId: 'created-2',
        kind: 'card',
        draft: { brand: 'Mastercard' },
      });
      assert.deepEqual(editRes, { ok: true, id: 'created-2' });
      const editedBody = puts[0]!.body;
      assert.deepEqual(editedBody.unknownExtra, { keep: true });
      assert.deepEqual(editedBody.attachments, [{ id: 'att-card' }]);
      assert.deepEqual(editedBody.fields, [{ type: 1, name: 'enc-n', value: 'enc-v' }]);
      const editedCard = editedBody.card as Record<string, string>;
      assert.equal(await decryptV1String(editedCard.brand!, cardKey), 'Mastercard');
      assert.equal(editedCard.number, cardObj.number);

      // Wrong type rejected on edit.
      const wrongType = await ctrl.handleSaveItemsMessage({
        type: 'vaultEditItem',
        itemId: 'created-1',
        kind: 'card',
        draft: { brand: 'Visa' },
      });
      assert.equal(wrongType.ok, false);
      if (!wrongType.ok) assert.equal(wrongType.code, 'wrong_type');
    }
  });

  it('aborts queued concurrent saves and rejects stale results when vault locks mid-flight', async () => {
    const now = Date.now();
    const mock = createMockExt();
    await seedUnlockedVault(mock, now);

    let firstStarted!: () => void;
    let releaseFirst!: () => void;
    const startedPromise = new Promise<void>((r) => {
      firstStarted = r;
    });
    const gatePromise = new Promise<void>((r) => {
      releaseFirst = r;
    });
    let fetchCalls = 0;

    const ctrl = createBackgroundController(
      mock.ext,
      (async (input) => {
        fetchCalls++;
        if (String(input).endsWith('/api/ciphers')) {
          firstStarted();
          await gatePromise;
          return jsonRes({ id: 'late-note' });
        }
        return jsonRes({ ciphers: [], profile: {} });
      }) as typeof fetch,
      { now: () => now },
    );

    const p1 = ctrl.handleSaveItemsMessage({
      type: 'vaultCreateItem',
      kind: 'note',
      draft: { name: 'First', notes: 'a' },
    });
    const p2 = ctrl.handleSaveItemsMessage({
      type: 'vaultCreateItem',
      kind: 'note',
      draft: { name: 'Second', notes: 'b' },
    });

    await startedPromise;
    await ctrl.handleMessage({ type: 'lock' });
    releaseFirst();

    const [r1, r2] = await Promise.all([p1, p2]);
    assert.equal(r1.ok, false);
    if (!r1.ok) assert.equal(r1.code, 'locked');
    assert.equal(r2.ok, false);
    if (!r2.ok) assert.equal(r2.code, 'locked');
    assert.equal(fetchCalls, 1);
  });

  it('dispatches click-only card and identity fill to top frame and blocks wrong-type/trashed/shared/restricted URLs', async () => {
    const now = Date.now();
    const userKey: UnwrappedUserKey = { version: 1, rawKey: randomBytes(64) };
    const itemKey = randomBytes(64);
    const wrappedItemKey = await encryptV1(itemKey, userKey.rawKey);
    const enc = (s: string) => encryptV1(utf8ToBytes(s), itemKey);

    const cardCipher: Record<string, unknown> = {
      id: 'card-1',
      type: 3,
      key: wrappedItemKey,
      name: await enc('Main Card'),
      card: {
        cardholderName: await enc('Ada Lovelace'),
        brand: await enc('Visa'),
        number: await enc(TEST_CARD_LUHN_OK),
        expMonth: await enc('10'),
        expYear: await enc('2029'),
        code: await enc(TEST_CVV),
      },
    };
    const identityCipher: Record<string, unknown> = {
      id: 'id-1',
      type: 4,
      key: wrappedItemKey,
      name: await enc('Home Identity'),
      identity: {
        firstName: await enc('Ada'),
        lastName: await enc('Lovelace'),
        email: await enc('ada@example.test'),
        ssn: await enc(TEST_SSN),
      },
    };
    const trashedCard: Record<string, unknown> = {
      ...cardCipher,
      id: 'card-trashed',
      deletedDate: '2027-01-01T00:00:00Z',
    };
    const sharedCard: Record<string, unknown> = {
      ...cardCipher,
      id: 'card-shared',
      organizationId: 'org-1',
    };

    const dispatched: Array<{ tabId: number; msg: unknown; options?: { frameId?: number } }> = [];
    const tabs: TabInfo[] = [
      { id: 10, url: 'https://checkout.example.test/pay', active: true },
      { id: 11, url: 'chrome://settings', active: false },
      { id: 12, url: 'about:blank', active: false },
      { id: 13, url: 'moz-extension://abc123/popup.html', active: false },
      { id: 14, url: 'chrome-extension://abc123/popup.html', active: false },
      { id: 15, url: 'javascript:alert(1)', active: false },
    ];
    const mock = createMockExt({
      tabs,
      onSendMessage: (tabId, msg, options) => {
        dispatched.push({ tabId, msg, options });
      },
    });
    await seedUnlockedVault(mock, now, {
      userKey,
      accessToken: null,
      ciphers: [cardCipher, identityCipher, trashedCard, sharedCard],
    });
    const ctrl = createBackgroundController(mock.ext, (async () => jsonRes({})) as typeof fetch, {
      now: () => now,
    });

    // Happy path: card fill to top frame (frameId: 0), zero secrets in response.
    const cardOk = await ctrl.handleSaveItemsMessage({
      type: 'fillCardItem',
      itemId: 'card-1',
      tabId: 10,
      expectedOrigin: 'https://checkout.example.test',
    });
    assert.deepEqual(cardOk, { ok: true, tabId: 10, origin: 'https://checkout.example.test' });
    assert.equal(JSON.stringify(cardOk).includes(TEST_CARD_LUHN_OK), false);
    assert.equal(JSON.stringify(cardOk).includes(TEST_CVV), false);
    assert.deepEqual(dispatched[0], {
      tabId: 10,
      options: { frameId: 0 },
      msg: {
        type: 'notchkey:fillCard',
        data: {
          cardholderName: 'Ada Lovelace',
          brand: 'Visa',
          number: TEST_CARD_LUHN_OK,
          expMonth: '10',
          expYear: '2029',
          code: TEST_CVV,
        },
      },
    });

    // Happy path: identity fill using active tab.
    const idOk = await ctrl.handleSaveItemsMessage({
      type: 'fillIdentityItem',
      itemId: 'id-1',
    });
    assert.deepEqual(idOk, { ok: true, tabId: 10, origin: 'https://checkout.example.test' });
    assert.equal(JSON.stringify(idOk).includes(TEST_SSN), false);
    assert.deepEqual(dispatched[1]!.options, { frameId: 0 });
    const sentIdMsg = dispatched[1]!.msg as { type: string; data: Record<string, string | null> };
    assert.equal(sentIdMsg.type, 'notchkey:fillIdentity');
    assert.equal(sentIdMsg.data.firstName, 'Ada');
    assert.equal(sentIdMsg.data.ssn, TEST_SSN);

    // Wrong type rejected.
    const wrongCard = await ctrl.handleSaveItemsMessage({ type: 'fillCardItem', itemId: 'id-1', tabId: 10 });
    assert.equal(wrongCard.ok, false);
    if (!wrongCard.ok) assert.equal(wrongCard.code, 'wrong_type');

    const wrongId = await ctrl.handleSaveItemsMessage({ type: 'fillIdentityItem', itemId: 'card-1', tabId: 10 });
    assert.equal(wrongId.ok, false);
    if (!wrongId.ok) assert.equal(wrongId.code, 'wrong_type');

    // Trashed & shared rejected.
    const trashedRes = await ctrl.handleSaveItemsMessage({ type: 'fillCardItem', itemId: 'card-trashed', tabId: 10 });
    assert.equal(trashedRes.ok, false);
    if (!trashedRes.ok) assert.equal(trashedRes.code, 'item_trashed');

    const sharedRes = await ctrl.handleSaveItemsMessage({ type: 'fillCardItem', itemId: 'card-shared', tabId: 10 });
    assert.equal(sharedRes.ok, false);
    if (!sharedRes.ok) assert.equal(sharedRes.code, 'shared_unsupported');

    // Origin mismatch rejected.
    const originRes = await ctrl.handleSaveItemsMessage({
      type: 'fillCardItem',
      itemId: 'card-1',
      tabId: 10,
      expectedOrigin: 'https://other.example.test',
    });
    assert.equal(originRes.ok, false);
    if (!originRes.ok) assert.equal(originRes.code, 'origin_mismatch');

    // All restricted URLs rejected.
    for (const restrictedTabId of [11, 12, 13, 14, 15]) {
      const r = await ctrl.handleSaveItemsMessage({
        type: 'fillCardItem',
        itemId: 'card-1',
        tabId: restrictedTabId,
      });
      assert.equal(r.ok, false, `Expected restricted_url for tab ${restrictedTabId}`);
      if (!r.ok) assert.equal(r.code, 'restricted_url');
    }

    assert.equal(dispatched.length, 2);
  });

  it('enforces master-password reprompt on vaultEditItem, fillCardItem, and fillIdentityItem', async () => {
    let now = 1_700_000_000_000;
    const dispatched: Array<{ tabId: number; msg: unknown }> = [];
    const mock = createMockExt({
      tabs: [{ id: 10, url: 'https://checkout.example.test/pay', active: true }],
      onSendMessage: (tabId, msg) => dispatched.push({ tabId, msg }),
    });
    const password = 'Master-Test-Password-99!';
    const email = 'owner@example.test';
    const kdf = { kdf: 0 as const, iterations: 5000 };
    const mk = await deriveMasterKey(password, email, kdf);
    const stretched = await stretchMasterKey(mk);
    const userKey: UnwrappedUserKey = { version: 1, rawKey: randomBytes(64) };
    const wrappedUserKey = await encryptV1(userKey.rawKey, stretched);
    const enc = (s: string) => encryptV1(utf8ToBytes(s), userKey.rawKey);

    const noteCipher: Record<string, unknown> = {
      id: 'note-rep',
      type: 2,
      reprompt: 1,
      name: await enc('Protected Note'),
      notes: await enc('top-secret'),
      secureNote: { type: 0 },
    };
    const cardCipher: Record<string, unknown> = {
      id: 'card-rep',
      type: 3,
      reprompt: 1,
      name: await enc('Protected Card'),
      card: {
        cardholderName: await enc('Ada Lovelace'),
        brand: await enc('Visa'),
        number: await enc(TEST_CARD_LUHN_OK),
        expMonth: await enc('10'),
        expYear: await enc('2029'),
        code: await enc(TEST_CVV),
      },
    };
    const idCipher: Record<string, unknown> = {
      id: 'id-rep',
      type: 4,
      reprompt: 1,
      name: await enc('Protected ID'),
      identity: {
        firstName: await enc('Ada'),
        lastName: await enc('Lovelace'),
        ssn: await enc(TEST_SSN),
      },
    };
    const badCardCipher: Record<string, unknown> = {
      id: 'card-bad-rep',
      type: 3,
      reprompt: 2,
      name: await enc('Invalid Reprompt Card'),
      card: { number: await enc(TEST_CARD_LUHN_OK) },
    };
    const byId = new Map<string, Record<string, unknown>>([
      ['note-rep', noteCipher],
      ['card-rep', cardCipher],
      ['id-rep', idCipher],
      ['card-bad-rep', badCardCipher],
    ]);

    const account: StoredAccount = {
      serverUrl: BASE,
      email,
      kdf,
      wrappedUserKey,
      deviceId: 'dev-1',
      encryptedRefreshToken: null,
    };
    await mock.ext.storage.local.set({
      [LOCAL_ACCOUNT]: account,
      [LOCAL_SYNC_CACHE]: {
        syncedAt: now,
        ciphers: [noteCipher, cardCipher, idCipher, badCardCipher],
      },
    });
    await mock.ext.storage.session.set({
      userKeyB64: bytesToBase64(userKey.rawKey),
      userKeyVersion: userKey.version,
      accessToken: TOKEN,
      lockAt: now + 300_000,
      stayDuration: '12h',
    });

    const putBodies: string[] = [];
    const fetchImpl: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url.includes('/api/ciphers/')) {
        const id = url.split('/api/ciphers/')[1]!;
        return byId.has(id) ? jsonRes(byId.get(id)) : jsonRes({}, 404);
      }
      if (method === 'PUT' && url.includes('/api/ciphers/')) {
        putBodies.push(String(init?.body ?? ''));
        const id = url.split('/api/ciphers/')[1]!;
        return jsonRes({ id });
      }
      return jsonRes({});
    };

    const ctrl = createBackgroundController(mock.ext, fetchImpl, {
      now: () => now,
      repromptTtlMs: 60_000,
      repromptBackoffMs: [0],
    });

    // Unverified reprompt items fail closed with zero PUTs and zero tab dispatches.
    const editBlocked = await ctrl.handleSaveItemsMessage({
      type: 'vaultEditItem',
      itemId: 'note-rep',
      kind: 'note',
      draft: { name: 'Tampered' },
    });
    assert.equal(editBlocked.ok, false);
    if (!editBlocked.ok) assert.equal(editBlocked.code, 'reprompt_required');
    assert.equal(putBodies.length, 0);

    const cardBlocked = await ctrl.handleSaveItemsMessage({
      type: 'fillCardItem',
      itemId: 'card-rep',
      tabId: 10,
    });
    assert.equal(cardBlocked.ok, false);
    if (!cardBlocked.ok) assert.equal(cardBlocked.code, 'reprompt_required');

    const idBlocked = await ctrl.handleSaveItemsMessage({
      type: 'fillIdentityItem',
      itemId: 'id-rep',
      tabId: 10,
    });
    assert.equal(idBlocked.ok, false);
    if (!idBlocked.ok) assert.equal(idBlocked.code, 'reprompt_required');

    const badRep = await ctrl.handleSaveItemsMessage({
      type: 'fillCardItem',
      itemId: 'card-bad-rep',
      tabId: 10,
    });
    assert.equal(badRep.ok, false);
    if (!badRep.ok) assert.equal(badRep.code, 'invalid_reprompt');
    assert.equal(dispatched.length, 0);

    // Verify note-rep -> editItem succeeds, card-rep still blocked (per-item allowance).
    const verNote = await ctrl.handleItemMessage({
      type: 'verifyReprompt',
      itemId: 'note-rep',
      masterPassword: password,
    });
    assert.equal(verNote.ok, true);
    const editOk = await ctrl.handleSaveItemsMessage({
      type: 'vaultEditItem',
      itemId: 'note-rep',
      kind: 'note',
      draft: { name: 'Updated Note' },
    });
    assert.equal(editOk.ok, true);
    assert.equal(putBodies.length, 1);
    const cardStillBlocked = await ctrl.handleSaveItemsMessage({
      type: 'fillCardItem',
      itemId: 'card-rep',
      tabId: 10,
    });
    assert.equal(cardStillBlocked.ok, false);
    if (!cardStillBlocked.ok) assert.equal(cardStillBlocked.code, 'reprompt_required');

    // Verify card-rep -> fillCardItem succeeds, then fails again once TTL expires.
    const verCard = await ctrl.handleItemMessage({
      type: 'verifyReprompt',
      itemId: 'card-rep',
      masterPassword: password,
    });
    assert.equal(verCard.ok, true);
    const cardOk = await ctrl.handleSaveItemsMessage({
      type: 'fillCardItem',
      itemId: 'card-rep',
      tabId: 10,
    });
    assert.equal(cardOk.ok, true);
    assert.equal(dispatched.length, 1);

    now += 61_000;
    const cardExpired = await ctrl.handleSaveItemsMessage({
      type: 'fillCardItem',
      itemId: 'card-rep',
      tabId: 10,
    });
    assert.equal(cardExpired.ok, false);
    if (!cardExpired.ok) assert.equal(cardExpired.code, 'reprompt_required');
    assert.equal(dispatched.length, 1);

    // Verify id-rep -> fillIdentityItem succeeds.
    const verId = await ctrl.handleItemMessage({
      type: 'verifyReprompt',
      itemId: 'id-rep',
      masterPassword: password,
    });
    assert.equal(verId.ok, true);
    const idOk = await ctrl.handleSaveItemsMessage({
      type: 'fillIdentityItem',
      itemId: 'id-rep',
      tabId: 10,
    });
    assert.equal(idOk.ok, true);
    assert.equal(dispatched.length, 2);
  });

  it('enforces revisionDate conflict checks on vaultEditItem before PUT and degrades safely when missing', async () => {
    const now = Date.now();
    const rev1 = '2027-01-01T10:00:00.000000Z';
    const rev2 = '2027-01-01T10:05:00.000000Z';
    const mock = createMockExt();
    const { userKey } = await seedUnlockedVault(mock, now);
    const encName = await encryptV1(utf8ToBytes('Cached Note'), userKey.rawKey);
    const encRepName = await encryptV1(utf8ToBytes('Protected Note'), userKey.rawKey);

    const cachedNote: Record<string, unknown> = {
      id: 'n-rev',
      type: 2,
      name: encName,
      secureNote: { type: 0 },
      reprompt: 0,
      revisionDate: rev1,
    };
    const cachedRep: Record<string, unknown> = {
      id: 'n-rep',
      type: 2,
      name: encRepName,
      secureNote: { type: 0 },
      reprompt: 1,
      revisionDate: rev1,
    };
    const cachedLegacy: Record<string, unknown> = {
      id: 'n-legacy',
      type: 2,
      name: encName,
      secureNote: { type: 0 },
      reprompt: 0,
    };

    await mock.ext.storage.local.set({
      [LOCAL_SYNC_CACHE]: {
        syncedAt: now,
        ciphers: [cachedNote, cachedRep, cachedLegacy],
      },
    });

    const serverById = new Map<string, Record<string, unknown>>([
      ['n-rev', { ...cachedNote }],
      ['n-rep', { ...cachedRep, revisionDate: rev2 }],
      ['n-legacy', { ...cachedLegacy }],
    ]);
    let puts = 0;
    let syncs = 0;

    const ctrl = createBackgroundController(
      mock.ext,
      (async (input, init) => {
        const url = String(input);
        const method = init?.method ?? 'GET';
        if (url.endsWith('/api/sync')) {
          syncs += 1;
          return jsonRes({ ciphers: [...serverById.values()], profile: {} });
        }
        const m = /\/api\/ciphers\/([^/]+)$/.exec(url);
        if (m && method === 'GET') {
          const found = serverById.get(decodeURIComponent(m[1]!));
          return found ? jsonRes(found) : jsonRes({}, 404);
        }
        if (m && method === 'PUT') {
          const id = decodeURIComponent(m[1]!);
          puts += 1;
          const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
          serverById.set(id, { ...body, revisionDate: rev2 });
          return jsonRes({ id });
        }
        return jsonRes({}, 404);
      }) as typeof fetch,
      { now: () => now },
    );

    // Matching revisionDate succeeds and PUTs cleanly.
    const matchRes = await ctrl.handleSaveItemsMessage({
      type: 'vaultEditItem',
      itemId: 'n-rev',
      kind: 'note',
      draft: { name: 'Updated Once' },
    });
    assert.deepEqual(matchRes, { ok: true, id: 'n-rev' });
    assert.equal(puts, 1);

    // Reprompt gate still runs before conflict check (zero PUT, zero sync).
    const syncsBeforeRep = syncs;
    const repRes = await ctrl.handleSaveItemsMessage({
      type: 'vaultEditItem',
      itemId: 'n-rep',
      kind: 'note',
      draft: { name: 'Should Fail Reprompt' },
      expectedRevisionDate: rev1,
    });
    assert.equal(repRes.ok, false);
    if (!repRes.ok) assert.equal(repRes.code, 'reprompt_required');
    assert.equal(puts, 1);
    assert.equal(syncs, syncsBeforeRep);

    // Explicit stale expectedRevisionDate conflicts even if cache has rev2.
    const serverSnapshot = structuredClone(serverById.get('n-rev'));
    const explicitConflict = await ctrl.handleSaveItemsMessage({
      type: 'vaultEditItem',
      itemId: 'n-rev',
      kind: 'note',
      draft: { name: 'Stale Write' },
      expectedRevisionDate: rev1,
    });
    assert.equal(explicitConflict.ok, false);
    if (!explicitConflict.ok) {
      assert.equal(explicitConflict.code, 'conflict');
      assert.match(explicitConflict.error, /changed on another device/i);
    }
    assert.equal(puts, 1);
    assert.ok(syncs > syncsBeforeRep);
    assert.deepEqual(serverById.get('n-rev'), serverSnapshot);

    // Cached stale revisionDate (changed on another device) conflicts with zero PUT.
    const rev3 = '2027-01-01T10:10:00.000000Z';
    serverById.set('n-rev', { ...serverById.get('n-rev')!, revisionDate: rev3 });
    const syncsBeforeCachedConflict = syncs;
    const cachedConflict = await ctrl.handleSaveItemsMessage({
      type: 'vaultEditItem',
      itemId: 'n-rev',
      kind: 'note',
      draft: { name: 'Stale Cached Write' },
    });
    assert.equal(cachedConflict.ok, false);
    if (!cachedConflict.ok) {
      assert.equal(cachedConflict.code, 'conflict');
      assert.match(cachedConflict.error, /changed on another device/i);
    }
    assert.equal(puts, 1);
    assert.ok(syncs > syncsBeforeCachedConflict);
    assert.equal(serverById.get('n-rev')!.revisionDate, rev3);

    // Missing revisionDate degrades safely without blocking legacy fixtures.
    const legacyRes = await ctrl.handleSaveItemsMessage({
      type: 'vaultEditItem',
      itemId: 'n-legacy',
      kind: 'note',
      draft: { name: 'Legacy Updated' },
    });
    assert.deepEqual(legacyRes, { ok: true, id: 'n-legacy' });
    assert.equal(puts, 2);
  });
});
