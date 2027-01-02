import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { createBackgroundController } from '../src/background/controller.js';
import { LOCAL_ARCHIVED_IDS_KEY } from '../src/background/hygiene.js';
import { LOCAL_CUSTOM_ICONS_KEY } from '../src/background/icons.js';
import { bytesToBase64, utf8ToBytes } from '../src/crypto/bytes.js';
import { encryptV1 } from '../src/crypto/enc-v1.js';
import { deriveMasterKey, stretchMasterKey } from '../src/crypto/kdf.js';
import { decryptExportJson } from '../src/crypto/export.js';
import { hibpPrefixAndSuffix } from '../src/core/health.js';
import {
  LOCAL_ACCOUNT,
  LOCAL_ALIAS_KEYS,
  LOCAL_SYNC_CACHE,
} from '../src/platform/storage-keys.js';
import type { WebExtApi } from '../src/platform/ext.js';
import type { BgToolRequest } from '../src/types/messages.js';
import type { StoredAccount } from '../src/types/vault.js';

const DEMO_PW = 'WeakPass123';
const DEMO_STRONG_PW = 'Str0ng!Example#Pass2027$Z';
const DEMO_ALIAS_KEY = 'sl_demo_secret_not_real_12345';
const EXPORT_PW = 'ExportPassphrase!2027';

// Valid minimal 1x1 PNG (67 bytes).
const TINY_PNG_B64 =
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+X2Z0AAAAASUVORK5CYII=';

function createMockExt(opts?: {
  onLocalGet?: (keys?: string | string[] | null) => Promise<void> | void;
}) {
  const local = new Map<string, unknown>();
  const session = new Map<string, unknown>();
  const makeStore = (
    map: Map<string, unknown>,
    onGet?: (keys?: string | string[] | null) => Promise<void> | void,
  ) => ({
    async get(keys?: string | string[] | null) {
      if (onGet) await onGet(keys);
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

  const ext: WebExtApi = {
    storage: { local: makeStore(local, opts?.onLocalGet), session: makeStore(session) },
    alarms: { create() {}, async clear() { return true; }, onAlarm: { addListener() {} } },
    permissions: { async contains() { return false; }, async request() { return false; } },
    runtime: {
      id: 'mock-ext-id',
      getURL: (p) => `chrome-extension://mock-ext-id/${p}`,
      async sendMessage<T = unknown>() { return undefined as T; },
      onMessage: { addListener() {} },
    },
  };
  return { ext, local, session };
}

async function seedUnlockedVault(mock: ReturnType<typeof createMockExt>, now: number) {
  const userKey = crypto.getRandomValues(new Uint8Array(64));
  const enc = (s: string) => encryptV1(utf8ToBytes(s), userKey);
  const account: StoredAccount = {
    serverUrl: 'https://vault.example.test',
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
      ciphers: [
        {
          id: 'item-1',
          type: 1,
          name: await enc('Alpha Site'),
          notes: await enc('Sign in with Google'),
          revisionDate: '2020-01-01T00:00:00Z',
          login: {
            username: await enc('ada@example.test'),
            password: await enc(DEMO_PW),
            totp: null,
            uris: [{ uri: await enc('https://alpha.example.test/login'), match: 0 }],
          },
        },
        {
          id: 'item-2',
          type: 1,
          name: await enc('Alpha Copy'),
          notes: null,
          revisionDate: '2026-10-01T00:00:00Z',
          login: {
            username: await enc('ada@example.test'),
            password: await enc(DEMO_PW),
            totp: await enc('JBSWY3DPEHPK3PXP'),
            uris: [{ uri: await enc('https://alpha.example.test/login'), match: 0 }],
          },
        },
        {
          id: 'item-3',
          type: 1,
          name: await enc('Strong Site'),
          notes: null,
          revisionDate: '2026-10-01T00:00:00Z',
          login: {
            username: await enc('ada@example.test'),
            password: await enc(DEMO_STRONG_PW),
            totp: await enc('JBSWY3DPEHPK3PXP'),
            uris: [{ uri: await enc('https://strong.example.test/'), match: 0 }],
          },
        },
        {
          id: 'item-4',
          type: 1,
          name: await enc('SSO Site'),
          notes: await enc('Sign in with Google'),
          revisionDate: '2026-10-01T00:00:00Z',
          login: {
            username: await enc('ada@example.test'),
            password: null,
            totp: null,
            uris: [{ uri: await enc('https://sso.example.test/'), match: 0 }],
          },
        },
      ],
    },
  });
  await mock.ext.storage.session.set({
    userKeyB64: bytesToBase64(userKey),
    userKeyVersion: 1,
    accessToken: null,
    lockAt: now + 60_000,
    stayDuration: '12h',
  });
}

describe('Wave 3/4/5 background controller message wiring', () => {
  it('fails closed with locked error on every tool route when vault is locked', async () => {
    const mock = createMockExt();
    const ctrl = createBackgroundController(mock.ext);
    const routes: BgToolRequest[] = [
      { type: 'healthAudit' },
      { type: 'healthHibpCheck', confirmedNetworkOptIn: true },
      { type: 'aliasGenerateLocal', mode: 'plus', baseEmail: 'ada@example.test', label: 'shop' },
      { type: 'aliasSaveApiKey', provider: 'simplelogin', apiKey: DEMO_ALIAS_KEY },
      { type: 'aliasRemoveApiKey', provider: 'simplelogin' },
      { type: 'aliasListProviders' },
      { type: 'aliasCreateProvider', provider: 'simplelogin', confirmedNetworkOptIn: true },
      { type: 'exportEncryptedJson', password: EXPORT_PW },
      { type: 'exportPlaintextCsv', allowPlaintextCsv: true },
      { type: 'importPreview', format: 'chrome-csv', raw: 'name,url,username,password\n' },
      { type: 'importCommit', format: 'chrome-csv', raw: 'name,url,username,password\n' },
      { type: 'hygieneScanDuplicates' },
      { type: 'hygienePreviewMerge', keepId: 'item-1', removeIds: ['item-2'] },
      { type: 'hygieneExecuteMerge', confirmed: true, keepId: 'item-1', removeIds: ['item-2'] },
      { type: 'hygieneListArchived' },
      { type: 'hygieneSetArchived', itemId: 'item-1', archived: true },
      { type: 'hygieneClassifyLogins' },
      { type: 'iconSet', itemId: 'item-1', bytesB64: TINY_PNG_B64, mime: 'image/png' },
      { type: 'iconGet', itemId: 'item-1' },
      { type: 'iconRemove', itemId: 'item-1' },
      { type: 'iconQuota' },
      { type: 'iconPruneOrphans' },
    ];
    for (const req of routes) {
      const res = await ctrl.handleToolMessage(req);
      assert.equal(res.ok, false, `${req.type} must fail closed when locked`);
      if (!res.ok) assert.equal(res.reason, 'locked', `${req.type} must report reason=locked`);
    }
  });

  it('wires health, alias, import/export, hygiene, and icons cleanly without leaking secrets and wipes on signOut', async () => {
    const now = Date.parse('2027-01-01T00:00:00Z');
    const mock = createMockExt();
    await seedUnlockedVault(mock, now);
    const { prefix: weakPrefix, suffix: weakSuffix } = hibpPrefixAndSuffix(DEMO_PW);
    const { suffix: strongSuffix } = hibpPrefixAndSuffix(DEMO_STRONG_PW);
    const fetchUrls: string[] = [];
    const mergeOps: string[] = [];
    const importedNames: string[] = [];

    const ctrl = createBackgroundController(
      mock.ext,
      async (input) => {
        const url = String(input);
        fetchUrls.push(url);
        if (url.includes('pwnedpasswords.com/range/')) {
          return new Response(
            url.endsWith(weakPrefix) ? `${weakSuffix}:99\r\n` : `${strongSuffix}:0\r\n`,
            { status: 200 },
          );
        }
        if (url.includes('simplelogin.io')) {
          return new Response(JSON.stringify({ alias: 'wired.12@alias.example.test' }), { status: 201 });
        }
        return new Response('unexpected', { status: 500 });
      },
      {
        now: () => now,
        saveMergedCipher: async (keepId) => {
          mergeOps.push(`save:${keepId}`);
          return { ok: true };
        },
        trashCipher: async (id) => {
          mergeOps.push(`trash:${id}`);
          return { ok: true };
        },
        createImportItem: async (item) => {
          importedNames.push(item.name);
          return { id: `imp-${importedNames.length}` };
        },
      },
    );

    // 1. Health controller
    const auditRes = await ctrl.handleToolMessage({ type: 'healthAudit' });
    assert.equal(auditRes.ok, true);
    if (auditRes.ok && 'audit' in auditRes) {
      assert.equal(auditRes.audit.summary.reusedGroupCount, 1);
      assert.doesNotMatch(JSON.stringify(auditRes.audit), new RegExp(DEMO_PW));
    }
    const hibpDenied = await ctrl.handleToolMessage({ type: 'healthHibpCheck', confirmedNetworkOptIn: false });
    assert.equal(hibpDenied.ok, false);
    const hibpOk = await ctrl.handleToolMessage({ type: 'healthHibpCheck', confirmedNetworkOptIn: true });
    assert.equal(hibpOk.ok, true);
    if (hibpOk.ok && 'hibp' in hibpOk) {
      assert.deepEqual(hibpOk.hibp.breachedItemIds.sort(), ['item-1', 'item-2']);
    }

    // 2. Alias controller (sealed API key at rest; zero secret echo)
    const localAlias = await ctrl.handleToolMessage({
      type: 'aliasGenerateLocal',
      mode: 'plus',
      baseEmail: 'ada@example.test',
      label: 'wire',
    });
    assert.equal(localAlias.ok, true);
    if (localAlias.ok && 'alias' in localAlias) assert.equal(localAlias.alias, 'ada+wire@example.test');
    const savedKey = await ctrl.handleToolMessage({
      type: 'aliasSaveApiKey',
      provider: 'simplelogin',
      apiKey: DEMO_ALIAS_KEY,
    });
    assert.equal(savedKey.ok, true);
    assert.doesNotMatch(JSON.stringify(mock.local.get(LOCAL_ALIAS_KEYS)), new RegExp(DEMO_ALIAS_KEY));
    const providers = await ctrl.handleToolMessage({ type: 'aliasListProviders' });
    assert.equal(providers.ok, true);
    if (providers.ok && 'configured' in providers) {
      assert.deepEqual(providers.configured, { simplelogin: true, addyio: false, relay: false });
    }
    const provAlias = await ctrl.handleToolMessage({
      type: 'aliasCreateProvider',
      provider: 'simplelogin',
      confirmedNetworkOptIn: true,
    });
    assert.equal(provAlias.ok, true);
    if (provAlias.ok && 'alias' in provAlias) assert.equal(provAlias.alias, 'wired.12@alias.example.test');

    // 3. Import / Export
    const expRes = await ctrl.handleToolMessage({ type: 'exportEncryptedJson', password: EXPORT_PW });
    assert.equal(expRes.ok, true);
    if (expRes.ok && 'serialized' in expRes) {
      assert.doesNotMatch(expRes.serialized, /Alpha Site/);
      const dec = (await decryptExportJson(JSON.parse(expRes.serialized), EXPORT_PW)) as { items: unknown[] };
      assert.equal(dec.items.length, 4);
    }
    const csvDenied = await ctrl.handleToolMessage({ type: 'exportPlaintextCsv', allowPlaintextCsv: false });
    assert.equal(csvDenied.ok, false);
    const chromeCsv =
      'name,url,username,password\n' +
      `Alpha Site,https://alpha.example.test/login,ada@example.test,${DEMO_PW}\n` +
      'New Site,https://new.example.test/,ada@example.test,NewPass!2027#\n';
    const previewRes = await ctrl.handleToolMessage({ type: 'importPreview', format: 'chrome-csv', raw: chromeCsv });
    assert.equal(previewRes.ok, true);
    if (previewRes.ok && 'preview' in previewRes) {
      assert.equal(previewRes.preview.duplicateCount, 1);
      assert.equal(previewRes.preview.uniqueCount, 1);
    }
    const commitRes = await ctrl.handleToolMessage({ type: 'importCommit', format: 'chrome-csv', raw: chromeCsv });
    assert.equal(commitRes.ok, true);
    if (commitRes.ok && 'result' in commitRes) {
      assert.equal(commitRes.result.createdCount, 1);
      assert.equal(commitRes.result.skippedDuplicateCount, 1);
      assert.deepEqual(importedNames, ['New Site']);
    }

    // 4. Hygiene (duplicates, merge save-before-trash, sealed archive fallback, SSO classification)
    const dupRes = await ctrl.handleToolMessage({ type: 'hygieneScanDuplicates' });
    assert.equal(dupRes.ok, true);
    if (dupRes.ok && 'groups' in dupRes) assert.equal(dupRes.groups.length, 1);
    const prevMerge = await ctrl.handleToolMessage({
      type: 'hygienePreviewMerge',
      keepId: 'item-1',
      removeIds: ['item-2'],
    });
    assert.equal(prevMerge.ok, true);
    const unconfirmed = await ctrl.handleToolMessage({
      type: 'hygieneExecuteMerge',
      confirmed: false,
      keepId: 'item-1',
      removeIds: ['item-2'],
    });
    assert.equal(unconfirmed.ok, false);
    assert.deepEqual(mergeOps, []);
    const merged = await ctrl.handleToolMessage({
      type: 'hygieneExecuteMerge',
      confirmed: true,
      keepId: 'item-1',
      removeIds: ['item-2'],
    });
    assert.equal(merged.ok, true);
    assert.deepEqual(mergeOps, ['save:item-1', 'trash:item-2']);
    const archived = await ctrl.handleToolMessage({ type: 'hygieneSetArchived', itemId: 'item-3', archived: true });
    assert.equal(archived.ok, true);
    assert.doesNotMatch(String(mock.local.get(LOCAL_ARCHIVED_IDS_KEY) ?? ''), /item-3/);
    const authRes = await ctrl.handleToolMessage({ type: 'hygieneClassifyLogins' });
    assert.equal(authRes.ok, true);
    if (authRes.ok && 'authKinds' in authRes) {
      assert.equal(authRes.authKinds['item-1'], 'password');
      assert.equal(authRes.authKinds['item-4'], 'sso');
    }

    // 5. Local raster icons (PNG accepted, SVG rejected)
    const svgB64 = bytesToBase64(utf8ToBytes('<svg xmlns="http://www.w3.org/2000/svg"></svg>'));
    const badIcon = await ctrl.handleToolMessage({ type: 'iconSet', itemId: 'item-1', bytesB64: svgB64, mime: 'image/svg+xml' });
    assert.equal(badIcon.ok, false);
    const setIcon = await ctrl.handleToolMessage({ type: 'iconSet', itemId: 'item-1', bytesB64: TINY_PNG_B64, mime: 'image/png' });
    assert.equal(setIcon.ok, true);
    const getIcon = await ctrl.handleToolMessage({ type: 'iconGet', itemId: 'item-1' });
    assert.equal(getIcon.ok, true);
    if (getIcon.ok && 'record' in getIcon) assert.equal(getIcon.record?.mime, 'image/png');
    const quota = await ctrl.handleToolMessage({ type: 'iconQuota' });
    assert.equal(quota.ok, true);
    if (quota.ok && 'quota' in quota) assert.equal(quota.quota.count, 1);
    assert.ok(mock.local.has(LOCAL_CUSTOM_ICONS_KEY));

    // Sign-out wipes alias keys, archived IDs, and custom icons.
    await ctrl.handleMessage({ type: 'signOut' });
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(mock.local.has(LOCAL_ALIAS_KEYS), false);
    assert.equal(mock.local.has(LOCAL_ARCHIVED_IDS_KEY), false);
    assert.equal(mock.local.has(LOCAL_CUSTOM_ICONS_KEY), false);
    assert.ok(fetchUrls.length >= 2);
  });

  it('does not clobber concurrent tool calls when an overlapping call finishes first', async () => {
    const now = Date.parse('2027-01-01T00:00:00Z');
    const mock = createMockExt();
    await seedUnlockedVault(mock, now);
    const { prefix: weakPrefix, suffix: weakSuffix } = hibpPrefixAndSuffix(DEMO_PW);
    const { suffix: strongSuffix } = hibpPrefixAndSuffix(DEMO_STRONG_PW);

    let markFetchStarted!: () => void;
    const fetchStarted = new Promise<void>((r) => { markFetchStarted = r; });
    let releaseFetch!: () => void;
    const fetchGate = new Promise<void>((r) => { releaseFetch = r; });
    let gatedOnce = false;

    const ctrl = createBackgroundController(
      mock.ext,
      async (input) => {
        const url = String(input);
        if (url.includes('pwnedpasswords.com/range/')) {
          if (!gatedOnce) {
            gatedOnce = true;
            markFetchStarted();
            await fetchGate;
          }
          return new Response(
            url.endsWith(weakPrefix) ? `${weakSuffix}:42\r\n` : `${strongSuffix}:0\r\n`,
            { status: 200 },
          );
        }
        return new Response('unexpected', { status: 500 });
      },
      { now: () => now },
    );

    const callA = ctrl.handleToolMessage({ type: 'healthHibpCheck', confirmedNetworkOptIn: true });
    await fetchStarted;

    // Call B completes while Call A is still awaiting fetch.
    const callB = await ctrl.handleToolMessage({ type: 'healthAudit' });
    assert.equal(callB.ok, true);

    // Subsequent overlapping calls while Call A is still in flight must keep working.
    const callC = await ctrl.handleToolMessage({
      type: 'hygieneSetArchived',
      itemId: 'item-1',
      archived: true,
    });
    assert.equal(callC.ok, true);
    assert.ok(mock.local.has(LOCAL_ARCHIVED_IDS_KEY));

    const callD = await ctrl.handleToolMessage({
      type: 'aliasSaveApiKey',
      provider: 'simplelogin',
      apiKey: DEMO_ALIAS_KEY,
    });
    assert.equal(callD.ok, true);

    releaseFetch();
    const resA = await callA;
    assert.equal(resA.ok, true);
    if (resA.ok && 'hibp' in resA) {
      assert.deepEqual(resA.hibp.breachedItemIds.sort(), ['item-1', 'item-2']);
    }
  });

  it('does not resurrect session or seal with stale keys when locked mid-flight under concurrency', async () => {
    const now = Date.parse('2027-01-01T00:00:00Z');
    let markArchiveReadStarted!: () => void;
    const archiveReadStarted = new Promise<void>((r) => { markArchiveReadStarted = r; });
    let releaseArchiveRead!: () => void;
    const archiveReadGate = new Promise<void>((r) => { releaseArchiveRead = r; });
    let pausedArchiveOnce = false;

    const mock = createMockExt({
      onLocalGet: async (keys) => {
        if (keys === LOCAL_ARCHIVED_IDS_KEY && !pausedArchiveOnce) {
          pausedArchiveOnce = true;
          markArchiveReadStarted();
          await archiveReadGate;
        }
      },
    });
    await seedUnlockedVault(mock, now);
    const { prefix: weakPrefix, suffix: weakSuffix } = hibpPrefixAndSuffix(DEMO_PW);
    const { suffix: strongSuffix } = hibpPrefixAndSuffix(DEMO_STRONG_PW);

    let markFetchStarted!: () => void;
    const fetchStarted = new Promise<void>((r) => { markFetchStarted = r; });
    let releaseFetch!: () => void;
    const fetchGate = new Promise<void>((r) => { releaseFetch = r; });
    let pausedFetchOnce = false;

    const ctrl = createBackgroundController(
      mock.ext,
      async (input) => {
        const url = String(input);
        if (url.includes('pwnedpasswords.com/range/')) {
          if (!pausedFetchOnce) {
            pausedFetchOnce = true;
            markFetchStarted();
            await fetchGate;
          }
          return new Response(
            url.endsWith(weakPrefix) ? `${weakSuffix}:7\r\n` : `${strongSuffix}:0\r\n`,
            { status: 200 },
          );
        }
        return new Response('unexpected', { status: 500 });
      },
      { now: () => now },
    );

    // Call A holds an unlocked session context while awaiting HIBP fetch.
    const callA = ctrl.handleToolMessage({ type: 'healthHibpCheck', confirmedNetworkOptIn: true });
    await fetchStarted;

    // Call B passes the initial lock guard and pauses right before seal.seal().
    const callB = ctrl.handleToolMessage({
      type: 'hygieneSetArchived',
      itemId: 'item-1',
      archived: true,
    });
    await archiveReadStarted;

    // Lock the vault while both Call A and Call B are mid-flight.
    const lockRes = await ctrl.handleMessage({ type: 'lock' });
    assert.equal((lockRes as { ok?: boolean }).ok, true);

    // Call B resumes after lock: live openToolSession() must fail closed, never seal with stale userKey.
    releaseArchiveRead();
    const resB = await callB;
    assert.equal(resB.ok, false);
    assert.equal(mock.local.has(LOCAL_ARCHIVED_IDS_KEY), false);

    // Call A finishes after lock: must NOT restore any stale session.
    releaseFetch();
    await callA;

    for (const req of [
      { type: 'healthAudit' } as const,
      { type: 'aliasSaveApiKey', provider: 'simplelogin', apiKey: DEMO_ALIAS_KEY } as const,
      { type: 'hygieneSetArchived', itemId: 'item-2', archived: true } as const,
      { type: 'hygieneListArchived' } as const,
    ]) {
      const afterLock = await ctrl.handleToolMessage(req);
      assert.equal(afterLock.ok, false, `${req.type} must stay locked after overlapping calls`);
      if (!afterLock.ok) assert.equal(afterLock.reason, 'locked');
    }
    assert.equal(mock.local.has(LOCAL_ARCHIVED_IDS_KEY), false);
    assert.equal(mock.local.has(LOCAL_ALIAS_KEYS), false);
  });

  it('requires master password verification for bulk exports when any personal item has reprompt or invalid protection', async () => {
    const now = 1_700_000_000_000;
    const mock = createMockExt();
    const password = 'Master-Test-Password-99!';
    const email = 'owner@example.test';
    const kdf = { kdf: 0 as const, iterations: 5000 };
    const mk = await deriveMasterKey(password, email, kdf);
    const stretched = await stretchMasterKey(mk);
    const userKey = crypto.getRandomValues(new Uint8Array(64));
    const wrappedUserKey = await encryptV1(userKey, stretched);
    const enc = (s: string) => encryptV1(utf8ToBytes(s), userKey);

    const account: StoredAccount = {
      serverUrl: 'https://vault.example.test',
      email,
      kdf,
      wrappedUserKey,
      deviceId: 'dev-1',
      encryptedRefreshToken: null,
    };
    const normalLogin = {
      id: 'item-normal',
      type: 1,
      name: await enc('Normal Login'),
      notes: null,
      revisionDate: '2026-10-01T00:00:00Z',
      login: {
        username: await enc('ada@example.test'),
        password: await enc(DEMO_STRONG_PW),
        totp: null,
        uris: [{ uri: await enc('https://normal.example.test/'), match: 0 }],
      },
    };
    const repNote = {
      id: 'note-rep',
      type: 2,
      reprompt: 1,
      name: await enc('Protected Note'),
      notes: await enc('secret-note'),
      secureNote: { type: 0 },
    };
    await mock.ext.storage.local.set({
      [LOCAL_ACCOUNT]: account,
      [LOCAL_SYNC_CACHE]: {
        syncedAt: now,
        ciphers: [normalLogin, repNote],
      },
    });
    await mock.ext.storage.session.set({
      userKeyB64: bytesToBase64(userKey),
      userKeyVersion: 1,
      accessToken: 'live-access-token',
      lockAt: now + 300_000,
      stayDuration: '12h',
    });

    const ctrl = createBackgroundController(mock.ext, (async () => new Response(JSON.stringify({}), { status: 200, headers: { 'content-type': 'application/json' } })) as typeof fetch, {
      now: () => now,
      repromptBackoffMs: [0],
    });

    // Missing masterPassword fails closed for both export formats even when reprompt is on a note.
    const jsonBlocked = await ctrl.handleToolMessage({ type: 'exportEncryptedJson', password: EXPORT_PW });
    assert.equal(jsonBlocked.ok, false);
    if (!jsonBlocked.ok) assert.equal(jsonBlocked.reason, 'reprompt_required');

    const csvBlocked = await ctrl.handleToolMessage({ type: 'exportPlaintextCsv', allowPlaintextCsv: true });
    assert.equal(csvBlocked.ok, false);
    if (!csvBlocked.ok) assert.equal(csvBlocked.reason, 'reprompt_required');

    // Wrong masterPassword fails closed.
    const wrongJson = await ctrl.handleToolMessage({
      type: 'exportEncryptedJson',
      password: EXPORT_PW,
      masterPassword: 'wrong-password',
    });
    assert.equal(wrongJson.ok, false);
    if (!wrongJson.ok) assert.equal(wrongJson.reason, 'wrong_password');

    const wrongCsv = await ctrl.handleToolMessage({
      type: 'exportPlaintextCsv',
      allowPlaintextCsv: true,
      masterPassword: 'wrong-password',
    });
    assert.equal(wrongCsv.ok, false);
    if (!wrongCsv.ok) assert.equal(wrongCsv.reason, 'wrong_password');

    // Valid masterPassword allows both exports.
    const okJson = await ctrl.handleToolMessage({
      type: 'exportEncryptedJson',
      password: EXPORT_PW,
      masterPassword: password,
    });
    assert.equal(okJson.ok, true);

    const okCsv = await ctrl.handleToolMessage({
      type: 'exportPlaintextCsv',
      allowPlaintextCsv: true,
      masterPassword: password,
    });
    assert.equal(okCsv.ok, true);
    if (okCsv.ok && 'csv' in okCsv) assert.match(okCsv.csv, /Normal Login/);

    // Unrecognized protection flag also fails closed.
    await mock.ext.storage.local.set({
      [LOCAL_SYNC_CACHE]: {
        syncedAt: now,
        ciphers: [normalLogin, { ...repNote, reprompt: 2 }],
      },
    });
    const invalidBlocked = await ctrl.handleToolMessage({ type: 'exportPlaintextCsv', allowPlaintextCsv: true });
    assert.equal(invalidBlocked.ok, false);
    if (!invalidBlocked.ok) assert.equal(invalidBlocked.reason, 'reprompt_required');
  });
});
