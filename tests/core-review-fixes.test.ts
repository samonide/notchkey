import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { ALARM_AUTOLOCK, createBackgroundController } from '../src/background/controller.js';
import { CoreEngine } from '../src/core/engine.js';
import {
  MATCH_BASE_DOMAIN,
  MATCH_EXACT,
  MATCH_HOST,
  MATCH_STARTS_WITH,
  normalizeMatchType,
  parsePageUrl,
  parseSavedUri,
  SCHEME_HTTP,
  SCHEME_HTTPS,
} from '../src/core/url-parts.js';
import type { CoreItemInput } from '../src/core/wire.js';
import { bytesToBase64, utf8ToBytes } from '../src/crypto/bytes.js';
import { cborEncode, sealV2Item, wrapV1KeyWithV2, type CborValue } from '../src/crypto/cose.js';
import { encryptV1 } from '../src/crypto/enc-v1.js';
import { deriveMasterKey, stretchMasterKey } from '../src/crypto/kdf.js';
import { decryptVaultForCore, decryptVaultItems, type RawCipher, type UnwrappedUserKey } from '../src/crypto/vault.js';
import type { WebExtApi } from '../src/platform/ext.js';
import { LOCAL_ACCOUNT, LOCAL_SYNC_CACHE } from '../src/platform/storage-keys.js';

const ROOT = path.resolve(import.meta.dirname, '..', '..');
const WASM_PATH = path.join(ROOT, 'out', 'core', 'notchkey_core.wasm');
const PSL_BIN_PATH = path.join(ROOT, 'out', 'core', 'psl.bin');

const hasWasm = fs.existsSync(WASM_PATH) && fs.existsSync(PSL_BIN_PATH);

function requireWasmIfCi(): boolean {
  if (hasWasm) return true;
  if (process.env.CI === 'true') {
    assert.fail(`Missing built WASM/PSL artifacts in CI: ${WASM_PATH}, ${PSL_BIN_PATH}`);
  }
  return false;
}

function makeFakeExt() {
  const localData = new Map<string, unknown>();
  const sessionData = new Map<string, unknown>();
  const localGetKeys: string[][] = [];

  const makeArea = (store: Map<string, unknown>, record?: string[][]) => ({
    async get(keys?: string | string[] | Record<string, unknown> | null) {
      if (!keys) {
        record?.push(['*']);
        return Object.fromEntries(store.entries());
      }
      const list = typeof keys === 'string' ? [keys] : Array.isArray(keys) ? keys : Object.keys(keys);
      record?.push([...list]);
      const out: Record<string, unknown> = {};
      for (const k of list) {
        if (store.has(k)) out[k] = store.get(k);
      }
      return out;
    },
    async set(items: Record<string, unknown>) {
      for (const [k, v] of Object.entries(items)) store.set(k, v);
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
      local: makeArea(localData, localGetKeys),
      session: {
        ...makeArea(sessionData),
        async setAccessLevel() {},
      },
    },
    alarms: {
      async create() {},
      async clear() {
        return true;
      },
      onAlarm: { addListener() {} },
    },
    runtime: {
      id: 'test-ext-id',
      getURL: (p: string) => `chrome-extension://test-ext-id/${p}`,
      async sendMessage<T = unknown>(): Promise<T> {
        return undefined as T;
      },
      onMessage: { addListener() {} },
    },
    permissions: {
      async contains() {
        return true;
      },
      async request() {
        return true;
      },
    },
  };

  return { ext, localData, sessionData, localGetKeys };
}

function sha256Base64(text: string): string {
  return crypto.createHash('sha256').update(text, 'utf8').digest('base64');
}

describe('Review fix #1: unrecognized match types never fall back to Base Domain', () => {
  it('V1 and V2 map non-integer / unexpected match values to 255 (no match), only null/undefined to null', async () => {
    const v1Key: UnwrappedUserKey = { version: 1, rawKey: new Uint8Array(64).fill(0x21) };
    const enc = (s: string) => encryptV1(utf8ToBytes(s), v1Key.rawKey);

    const v1Cipher: RawCipher = {
      id: 'v1-weird-match',
      type: 1,
      name: await enc('V1 Weird'),
      login: {
        username: await enc('u'),
        uris: [
          { uri: await enc('https://str-never.example/'), match: '5' as unknown as number },
          { uri: await enc('https://float-match.example/'), match: 5.5 },
          { uri: await enc('https://bool-match.example/'), match: true as unknown as number },
          { uri: await enc('https://obj-match.example/'), match: {} as unknown as number },
          { uri: await enc('https://neg-match.example/'), match: -1 },
          { uri: await enc('https://high-match.example/'), match: 6 },
          { uri: await enc('https://null-match.example/'), match: null },
          { uri: await enc('https://undef-match.example/') },
        ],
      },
      deletedDate: null,
    };

    const [v1Item] = await decryptVaultForCore([v1Cipher], v1Key, 1);
    assert.ok(v1Item);
    assert.equal(v1Item.uris.length, 8);
    for (let i = 0; i < 6; i++) {
      assert.equal(v1Item.uris[i]!.match, 255, `V1 uri[${i}] must be 255, got ${v1Item.uris[i]!.match}`);
    }
    assert.equal(v1Item.uris[6]!.match, null);
    assert.equal(v1Item.uris[7]!.match, null);

    // V2 sealed CBOR item
    const kid = new Uint8Array(16).fill(0x11);
    const rawCoseKey = cborEncode(
      new Map<CborValue, CborValue>([
        [1, 4],
        [2, kid],
        [3, -70010],
        [4, [3, 4, 5, 6]],
        [-1, new Uint8Array(32).fill(0x33)],
      ]),
    );
    const padLen = 69 - rawCoseKey.length;
    const v2Raw = new Uint8Array(69);
    v2Raw.set(rawCoseKey);
    v2Raw.fill(padLen, rawCoseKey.length);
    const v2Key: UnwrappedUserKey = { version: 2, rawKey: v2Raw };
    const cipherKey = new Uint8Array(64).fill(0x44);
    const wrappedKey = '7.' + bytesToBase64(await wrapV1KeyWithV2(cipherKey, v2Raw));

    const { envelope, key: cek } = await sealV2Item(
      new Map<CborValue, CborValue>([
        ['name', 'V2 Weird'],
        [
          'typeData',
          new Map<CborValue, CborValue>([
            ['type', 'login'],
            ['username', 'u2'],
            [
              'uris',
              [
                new Map<CborValue, CborValue>([['uri', 'https://v2-str.example/'], ['match', '5']]),
                new Map<CborValue, CborValue>([['uri', 'https://v2-bool.example/'], ['match', true]]),
                new Map<CborValue, CborValue>([['uri', 'https://v2-neg.example/'], ['match', -1]]),
                new Map<CborValue, CborValue>([['uri', 'https://v2-high.example/'], ['match', 99]]),
                new Map<CborValue, CborValue>([['uri', 'https://v2-null.example/'], ['match', null]]),
                new Map<CborValue, CborValue>([['uri', 'https://v2-missing.example/']]),
              ],
            ],
          ]),
        ],
      ]),
    );
    const v2Cipher: RawCipher = {
      id: 'v2-weird-match',
      type: 1,
      key: wrappedKey,
      data: JSON.stringify({
        format_version: 1,
        wrapped_cek: await encryptV1(cek, cipherKey),
        envelope: bytesToBase64(envelope),
      }),
      deletedDate: null,
    };

    const [v2Item] = await decryptVaultForCore([v2Cipher], v2Key, 2);
    assert.ok(v2Item);
    assert.equal(v2Item.uris.length, 6);
    for (let i = 0; i < 4; i++) {
      assert.equal(v2Item.uris[i]!.match, 255, `V2 uri[${i}] must be 255, got ${v2Item.uris[i]!.match}`);
    }
    assert.equal(v2Item.uris[4]!.match, null);
    assert.equal(v2Item.uris[5]!.match, null);

    // End-to-end WASM check: match=255 must never match
    if (!requireWasmIfCi()) return;
    const engine = await CoreEngine.create(
      fs.readFileSync(WASM_PATH),
      new Uint8Array(fs.readFileSync(PSL_BIN_PATH)),
    );
    try {
      assert.equal(
        engine.buildIndex([
          {
            numericId: 1,
            name: v1Item.name,
            username: v1Item.username,
            noSiteMatch: false,
            uris: v1Item.uris.map((u) => ({
              parsed: parseSavedUri(u.uri),
              matchType: normalizeMatchType(u.match),
            })),
          },
        ]),
        true,
      );
      const resBad = engine.query('https://str-never.example/', '', { pageOnly: true });
      assert.equal(resBad?.rows.length, 0);
      const resGood = engine.query('https://null-match.example/', '', { pageOnly: true });
      assert.equal(resGood?.rows.length, 1);
    } finally {
      engine.wipe();
    }
  });
});

describe('Review fix #2: over-4096-byte pathQuery / hash truncation never causes false matches', () => {
  it('enforces fail-closed exact and starts-with rules while keeping base-domain and host working', async () => {
    if (!requireWasmIfCi()) return;
    const engine = await CoreEngine.create(
      fs.readFileSync(WASM_PATH),
      new Uint8Array(fs.readFileSync(PSL_BIN_PATH)),
    );
    try {
      const longPrefix = '/' + 'a'.repeat(4100);
      const longSavedExactA = `https://long.example${longPrefix}A`;
      const longSavedExactB = `https://long.example${longPrefix}B`;
      const longHashA = `https://longhash.example/p#${'h'.repeat(4100)}A`;
      const longHashB = `https://longhash.example/p#${'h'.repeat(4100)}B`;
      const shortPrefix = 'https://page-long.example/app/login';
      // 4094 ASCII bytes + 3-byte UTF-8 char = 4097 bytes; truncated at 4094 bytes on UTF-8 boundary
      const pageMultibyteCut = `https://mb.example/${'b'.repeat(4093)}\u20ac/tail`;
      const saved4095 = `https://mb.example/${'b'.repeat(4094)}`;

      const items: CoreItemInput[] = [
        // 1: Saved pathQuery > 4096 with Exact
        {
          numericId: 1,
          name: 'SavedLongExact',
          username: 'u',
          noSiteMatch: false,
          uris: [{ parsed: parseSavedUri(longSavedExactA), matchType: MATCH_EXACT }],
        },
        // 2: Saved pathQuery > 4096 with StartsWith
        {
          numericId: 2,
          name: 'SavedLongStarts',
          username: 'u',
          noSiteMatch: false,
          uris: [{ parsed: parseSavedUri(longSavedExactA), matchType: MATCH_STARTS_WITH }],
        },
        // 3: Saved pathQuery > 4096 with BaseDomain
        {
          numericId: 3,
          name: 'SavedLongBase',
          username: 'u',
          noSiteMatch: false,
          uris: [{ parsed: parseSavedUri(longSavedExactA), matchType: MATCH_BASE_DOMAIN }],
        },
        // 4: Saved pathQuery > 4096 with Host
        {
          numericId: 4,
          name: 'SavedLongHost',
          username: 'u',
          noSiteMatch: false,
          uris: [{ parsed: parseSavedUri(longSavedExactA), matchType: MATCH_HOST }],
        },
        // 5: Saved hash > 4096 with Exact
        {
          numericId: 5,
          name: 'SavedLongHashExact',
          username: 'u',
          noSiteMatch: false,
          uris: [{ parsed: parseSavedUri(longHashA), matchType: MATCH_EXACT }],
        },
        // 6: Saved hash > 4096 with StartsWith
        {
          numericId: 6,
          name: 'SavedLongHashStarts',
          username: 'u',
          noSiteMatch: false,
          uris: [{ parsed: parseSavedUri(longHashA), matchType: MATCH_STARTS_WITH }],
        },
        // 7: Short saved Exact vs long page
        {
          numericId: 7,
          name: 'ShortExact',
          username: 'u',
          noSiteMatch: false,
          uris: [{ parsed: parseSavedUri(`https://page-long.example/${'p'.repeat(4095)}`), matchType: MATCH_EXACT }],
        },
        // 8: Short saved StartsWith vs long page (fits fully)
        {
          numericId: 8,
          name: 'ShortStarts',
          username: 'u',
          noSiteMatch: false,
          uris: [{ parsed: parseSavedUri(shortPrefix), matchType: MATCH_STARTS_WITH }],
        },
        // 9: Saved 4095 bytes StartsWith vs page cut at 4094 bytes on UTF-8 boundary
        {
          numericId: 9,
          name: 'MbStarts',
          username: 'u',
          noSiteMatch: false,
          uris: [{ parsed: parseSavedUri(saved4095), matchType: MATCH_STARTS_WITH }],
        },
        // 10: Short saved Exact with hash vs page with >4096 hash
        {
          numericId: 10,
          name: 'HashExact',
          username: 'u',
          noSiteMatch: false,
          uris: [{ parsed: parseSavedUri(`https://page-hash.example/p#${'z'.repeat(4095)}`), matchType: MATCH_EXACT }],
        },
      ];

      assert.equal(engine.buildIndex(items), true);

      // Saved pq > 4096: Exact (1) and StartsWith (2) must NOT match even identical or prefix-matching URLs;
      // BaseDomain (3) and Host (4) MUST still match!
      const rLongA = engine.query(longSavedExactA, '', { pageOnly: true });
      assert.deepEqual(
        rLongA?.rows.map((r) => r.numericId).sort((a, b) => a - b),
        [3, 4],
      );
      const rLongB = engine.query(longSavedExactB, '', { pageOnly: true });
      assert.deepEqual(
        rLongB?.rows.map((r) => r.numericId).sort((a, b) => a - b),
        [3, 4],
      );

      // Saved hash > 4096: Exact (5) and StartsWith (6) must NOT match
      const rHashA = engine.query(longHashA, '', { pageOnly: true });
      assert.deepEqual(rHashA?.rows.map((r) => r.numericId), []);
      const rHashB = engine.query(longHashB, '', { pageOnly: true });
      assert.deepEqual(rHashB?.rows.map((r) => r.numericId), []);

      // Page pq > 4096: Exact (7) must NOT match even when first 4096 bytes match
      const rPageLongExact = engine.query(`https://page-long.example/${'p'.repeat(4095)}EXTRA`, '', {
        pageOnly: true,
      });
      assert.deepEqual(rPageLongExact?.rows.map((r) => r.numericId), []);

      // Page pq > 4096: StartsWith (8) MUST match when saved prefix fits fully
      const rPageLongStarts = engine.query(`${shortPrefix}?q=${'x'.repeat(5000)}`, '', { pageOnly: true });
      assert.deepEqual(rPageLongStarts?.rows.map((r) => r.numericId), [8]);

      // Page pq cut at 4094 bytes vs saved 4095 bytes: StartsWith (9) must NOT match
      const rMb = engine.query(pageMultibyteCut, '', { pageOnly: true });
      assert.deepEqual(rMb?.rows.map((r) => r.numericId), []);

      // Page hash > 4096: Exact (10) must NOT match
      const rPageHash = engine.query(`https://page-hash.example/p#${'z'.repeat(4095)}EXTRA`, '', {
        pageOnly: true,
      });
      assert.deepEqual(rPageHash?.rows.map((r) => r.numericId), []);
    } finally {
      engine.wipe();
    }
  });
});

describe('Review fix #3: V1 uriChecksum validation', () => {
  it('old login without an item key: allows valid or missing uriChecksum, rejects wrong or unreadable uriChecksum without hiding the item', async () => {
    const userKey: UnwrappedUserKey = { version: 1, rawKey: new Uint8Array(64).fill(0x55) };
    const otherKey = new Uint8Array(64).fill(0x99);
    const enc = (s: string, k = userKey.rawKey) => encryptV1(utf8ToBytes(s), k);

    const validUri = 'https://valid-cs.example/login';
    const swappedUri = 'https://evil-swapped.example/login';
    const unreadableUri = 'https://unreadable-cs.example/login';
    const missingUri = 'https://missing-cs.example/login';

    const cipher: RawCipher = {
      id: 'cs-item-1',
      type: 1,
      name: await enc('Checksum Item'),
      login: {
        username: await enc('alice@example.test'),
        uris: [
          {
            uri: await enc(validUri),
            match: null,
            uriChecksum: await enc(sha256Base64(validUri)),
          },
          {
            uri: await enc(swappedUri),
            match: null,
            // Checksum is for a different URL (server swapped encrypted URI field)
            uriChecksum: await enc(sha256Base64('https://real-bank.example/login')),
          },
          {
            uri: await enc(unreadableUri),
            match: null,
            // Encrypted with wrong key / corrupted MAC
            uriChecksum: await enc(sha256Base64(unreadableUri), otherKey),
          },
          {
            uri: await enc(missingUri),
            match: null,
            // Missing uriChecksum
          },
        ],
      },
      deletedDate: null,
    };

    const [coreItem] = await decryptVaultForCore([cipher], userKey, 1);
    assert.ok(coreItem);
    assert.equal(coreItem.failed, false);
    assert.equal(coreItem.name, 'Checksum Item');

    // Item still shows in plain vault list
    const [summary] = await decryptVaultItems([cipher], userKey, 1);
    assert.ok(summary);
    assert.equal(summary.error, undefined);
    assert.equal(summary.name, 'Checksum Item');

    if (!requireWasmIfCi()) return;
    const engine = await CoreEngine.create(
      fs.readFileSync(WASM_PATH),
      new Uint8Array(fs.readFileSync(PSL_BIN_PATH)),
    );
    try {
      assert.equal(
        engine.buildIndex([
          {
            numericId: 1,
            name: coreItem.name,
            username: coreItem.username,
            noSiteMatch: coreItem.failed,
            uris: coreItem.uris.map((u) => ({
              parsed: parseSavedUri(u.uri),
              matchType: normalizeMatchType(u.match),
            })),
          },
        ]),
        true,
      );

      assert.equal(engine.query(validUri, '', { pageOnly: true })?.rows.length, 1, 'Valid checksum must match');
      assert.equal(engine.query(missingUri, '', { pageOnly: true })?.rows.length, 1, 'An old login without a checksum must still match');
      assert.equal(engine.query(swappedUri, '', { pageOnly: true })?.rows.length, 0, 'Wrong checksum must never match');
      assert.equal(engine.query(unreadableUri, '', { pageOnly: true })?.rows.length, 0, 'Unreadable checksum must never match');
    } finally {
      engine.wipe();
    }
  });
});

describe('Review fixes #4, #5, #6: sync stamp, failure reasons + stale retry, and singleflight build', () => {
  it('warm queries never read syncCache from storage.local and still enforce strict lock expiry', async () => {
    if (!requireWasmIfCi()) return;
    const { ext, localGetKeys } = makeFakeExt();
    const userKey: UnwrappedUserKey = { version: 1, rawKey: new Uint8Array(64).fill(0x61) };
    const enc = (s: string) => encryptV1(utf8ToBytes(s), userKey.rawKey);

    await ext.storage.local.set({
      [LOCAL_ACCOUNT]: {
        serverUrl: 'https://vw.example.test',
        email: 'u@example.test',
        kdf: { kdf: 0, iterations: 600000 },
        wrappedUserKey: '2.fake|fake|fake',
        deviceId: 'dev-1',
        encryptedRefreshToken: null,
      },
      [LOCAL_SYNC_CACHE]: {
        syncedAt: 1000,
        ciphers: [
          {
            id: 'item-1',
            type: 1,
            name: await enc('Alpha'),
            login: { username: await enc('a'), uris: [{ uri: await enc('https://alpha.example') }] },
            deletedDate: null,
          },
        ],
      },
    });
    await ext.storage.session.set({
      userKeyB64: bytesToBase64(userKey.rawKey),
      userKeyVersion: 1,
      lockAt: Date.now() + 60_000,
      stayDuration: '4h',
    });

    const wasmBytes = fs.readFileSync(WASM_PATH);
    const pslBytes = new Uint8Array(fs.readFileSync(PSL_BIN_PATH));
    const controller = createBackgroundController(ext, fetch, {
      coreAssetLoader: async () => ({ wasmBytes, pslBytes }),
    });

    // Cold query: allowed to read LOCAL_SYNC_CACHE once
    const q1 = await controller.handleCoreQuery({ type: 'queryCore', query: 'alpha' });
    assert.equal(q1.coreAvailable, true);
    assert.equal(q1.matches.length, 1);

    // Clear recorded storage.local.get calls and run 5 warm queries
    localGetKeys.length = 0;
    for (const q of ['a', 'al', 'alp', 'alph', 'alpha']) {
      const res = await controller.handleCoreQuery({ type: 'queryCore', query: q });
      assert.equal(res.coreAvailable, true);
      assert.equal(res.matches.length, 1);
    }
    const readSyncCacheOnWarm = localGetKeys.some((keys) => keys.includes(LOCAL_SYNC_CACHE) || keys.includes('*'));
    assert.equal(readSyncCacheOnWarm, false, `Warm queries must not read syncCache; saw gets: ${JSON.stringify(localGetKeys)}`);

    // Strict expiry check still locks immediately on expired lockAt
    await ext.storage.session.set({ lockAt: Date.now() - 1000 });
    const qExp = await controller.handleCoreQuery({ type: 'queryCore', query: 'alpha' });
    assert.equal(qExp.coreAvailable, false);
    assert.equal(qExp.reason, 'locked');
    assert.equal(controller.coreIndex.hasActiveInstance(), false);
  });

  it('separates locked/stale/failed reasons, retries stale while unlocked, never retries after lock', async () => {
    if (!requireWasmIfCi()) return;
    const { ext } = makeFakeExt();
    const userKey: UnwrappedUserKey = { version: 1, rawKey: new Uint8Array(64).fill(0x62) };
    const enc = (s: string) => encryptV1(utf8ToBytes(s), userKey.rawKey);

    await ext.storage.local.set({
      [LOCAL_ACCOUNT]: {
        serverUrl: 'https://vw.example.test',
        email: 'u@example.test',
        kdf: { kdf: 0, iterations: 600000 },
        wrappedUserKey: '2.fake|fake|fake',
        deviceId: 'dev-2',
        encryptedRefreshToken: null,
      },
      [LOCAL_SYNC_CACHE]: {
        syncedAt: 1000,
        ciphers: [
          {
            id: 'old-item',
            type: 1,
            name: await enc('Old Item'),
            login: { username: await enc('o'), uris: [{ uri: await enc('https://old.example') }] },
            deletedDate: null,
          },
        ],
      },
    });
    await ext.storage.session.set({
      userKeyB64: bytesToBase64(userKey.rawKey),
      userKeyVersion: 1,
      lockAt: Date.now() + 60_000,
      stayDuration: '4h',
    });

    const wasmBytes = fs.readFileSync(WASM_PATH);
    const pslBytes = new Uint8Array(fs.readFileSync(PSL_BIN_PATH));
    let loadCalls = 0;
    let onFirstLoad: (() => Promise<void>) | null = null;

    const controller = createBackgroundController(ext, fetch, {
      coreAssetLoader: async () => {
        loadCalls++;
        if (loadCalls === 1 && onFirstLoad) {
          await onFirstLoad();
        }
        return { wasmBytes, pslBytes };
      },
    });

    // Simulate a sync landing mid-build while unlocked
    const newCipher = {
      id: 'new-item',
      type: 1,
      name: await enc('New Item'),
      login: { username: await enc('n'), uris: [{ uri: await enc('https://new.example') }] },
      deletedDate: null,
    };
    onFirstLoad = async () => {
      await ext.storage.local.set({
        [LOCAL_SYNC_CACHE]: { syncedAt: 2000, ciphers: [newCipher] },
      });
      controller.coreIndex.invalidateIndex();
    };

    const resAfterSync = await controller.handleCoreQuery({
      type: 'queryCore',
      pageUrl: 'https://new.example/',
      pageOnly: true,
    });
    assert.equal(resAfterSync.coreAvailable, true, 'Stale build during sync must retry and succeed');
    assert.deepEqual(resAfterSync.matches.map((m) => m.id), ['new-item']);
    assert.equal(loadCalls, 2);

    // Lock mid-build: must return reason: 'locked' and NEVER retry
    await controller.handleMessage({ type: 'lock' });
    await ext.storage.session.set({
      userKeyB64: bytesToBase64(userKey.rawKey),
      userKeyVersion: 1,
      lockAt: Date.now() + 60_000,
      stayDuration: '4h',
    });
    let lockLoadCalls = 0;
    const lockController = createBackgroundController(ext, fetch, {
      coreAssetLoader: async () => {
        lockLoadCalls++;
        if (lockLoadCalls === 1) {
          await lockController.handleMessage({ type: 'lock' });
        }
        return { wasmBytes, pslBytes };
      },
    });
    const resLocked = await lockController.handleCoreQuery({ type: 'queryCore', query: 'new' });
    assert.equal(resLocked.coreAvailable, false);
    assert.equal(resLocked.reason, 'locked');
    assert.equal(lockLoadCalls, 1, 'Must never retry after a lock');

    // Broken core: must return reason: 'failed'
    await ext.storage.session.set({
      userKeyB64: bytesToBase64(userKey.rawKey),
      userKeyVersion: 1,
      lockAt: Date.now() + 60_000,
      stayDuration: '4h',
    });
    const brokenController = createBackgroundController(ext, fetch, {
      coreAssetLoader: async () => {
        throw new Error('boom');
      },
    });
    const resFailed = await brokenController.handleCoreQuery({ type: 'queryCore', query: 'new' });
    assert.equal(resFailed.coreAvailable, false);
    assert.equal(resFailed.reason, 'failed');
  });

  it('deduplicates concurrent cold queries into a single build/decryption', async () => {
    if (!requireWasmIfCi()) return;
    const { ext, localGetKeys } = makeFakeExt();
    const userKey: UnwrappedUserKey = { version: 1, rawKey: new Uint8Array(64).fill(0x63) };
    const enc = (s: string) => encryptV1(utf8ToBytes(s), userKey.rawKey);

    await ext.storage.local.set({
      [LOCAL_ACCOUNT]: {
        serverUrl: 'https://vw.example.test',
        email: 'u@example.test',
        kdf: { kdf: 0, iterations: 600000 },
        wrappedUserKey: '2.fake|fake|fake',
        deviceId: 'dev-3',
        encryptedRefreshToken: null,
      },
      [LOCAL_SYNC_CACHE]: {
        syncedAt: 1000,
        ciphers: [
          {
            id: 'c-1',
            type: 1,
            name: await enc('Alpha One'),
            login: { username: await enc('a'), uris: [{ uri: await enc('https://one.example') }] },
            deletedDate: null,
          },
          {
            id: 'c-2',
            type: 1,
            name: await enc('Beta Two'),
            login: { username: await enc('b'), uris: [{ uri: await enc('https://two.example') }] },
            deletedDate: null,
          },
        ],
      },
    });
    await ext.storage.session.set({
      userKeyB64: bytesToBase64(userKey.rawKey),
      userKeyVersion: 1,
      lockAt: Date.now() + 60_000,
      stayDuration: '4h',
    });

    const wasmBytes = fs.readFileSync(WASM_PATH);
    const pslBytes = new Uint8Array(fs.readFileSync(PSL_BIN_PATH));
    let loadCalls = 0;
    const controller = createBackgroundController(ext, fetch, {
      coreAssetLoader: async () => {
        loadCalls++;
        await new Promise((r) => setTimeout(r, 30));
        return { wasmBytes, pslBytes };
      },
    });

    localGetKeys.length = 0;
    const [r1, r2, r3] = await Promise.all([
      controller.handleCoreQuery({ type: 'queryCore', pageUrl: 'https://one.example/', pageOnly: true }),
      controller.handleCoreQuery({ type: 'queryCore', pageUrl: 'https://two.example/', pageOnly: true }),
      controller.handleCoreQuery({ type: 'queryCore', query: 'beta' }),
    ]);

    assert.equal(loadCalls, 1, `Expected 1 shared build, got ${loadCalls}`);
    assert.equal(r1.coreAvailable, true);
    assert.deepEqual(r1.matches.map((m) => m.id), ['c-1']);
    assert.equal(r2.coreAvailable, true);
    assert.deepEqual(r2.matches.map((m) => m.id), ['c-2']);
    assert.equal(r3.coreAvailable, true);
    assert.deepEqual(r3.matches.map((m) => m.id), ['c-2']);
  });
});

describe('Review fix #7: per-item URI cap (>65,535) and 32 MiB limit with 10,000 long-field items', () => {
  it('does not fail index build when one item has >65,535 URIs', async () => {
    if (!requireWasmIfCi()) return;
    const engine = await CoreEngine.create(
      fs.readFileSync(WASM_PATH),
      new Uint8Array(fs.readFileSync(PSL_BIN_PATH)),
    );
    try {
      const parsedOne = parseSavedUri('https://huge-item.example/0');
      const manyUris = Array.from({ length: 70_000 }, () => ({
        parsed: parsedOne,
        matchType: MATCH_BASE_DOMAIN,
      }));
      const ok = engine.buildIndex([
        {
          numericId: 1,
          name: 'Huge URI Item',
          username: 'u',
          noSiteMatch: false,
          uris: manyUris,
        },
        {
          numericId: 2,
          name: 'Normal Item',
          username: 'u2',
          noSiteMatch: false,
          uris: [{ parsed: parseSavedUri('https://normal.example/login'), matchType: MATCH_BASE_DOMAIN }],
        },
      ]);
      assert.equal(ok, true, 'One item with >65,535 URIs must not break index build');
      assert.equal(engine.isAlive(), true);
      assert.deepEqual(
        engine.query('https://normal.example/', '', { pageOnly: true })?.rows.map((r) => r.numericId),
        [2],
      );
      assert.deepEqual(
        engine.query('https://huge-item.example/', '', { pageOnly: true })?.rows.map((r) => r.numericId),
        [1],
      );
    } finally {
      engine.wipe();
    }
  });

  it('builds and queries a 10,000-item vault with long fields inside the 32 MiB WASM memory limit', async () => {
    if (!requireWasmIfCi()) return;
    const engine = await CoreEngine.create(
      fs.readFileSync(WASM_PATH),
      new Uint8Array(fs.readFileSync(PSL_BIN_PATH)),
    );
    try {
      const longTail = 'x'.repeat(2000);
      const longPath = '/' + 'p'.repeat(2000);
      const items: CoreItemInput[] = Array.from({ length: 10_000 }, (_, i) => ({
        numericId: i,
        name: `LongItem ${i} ${longTail}`,
        username: `user${i}@example.test ${longTail}`,
        noSiteMatch: false,
        uris: [
          {
            parsed: parseSavedUri(`https://site${i % 500}.example${longPath}`),
            matchType: i === 42 ? MATCH_BASE_DOMAIN : MATCH_EXACT,
          },
        ],
      }));

      const ok = engine.buildIndex(items);
      assert.equal(ok, true, '10,000-item vault with long fields must fit in 32 MiB WASM memory');
      assert.equal(engine.isAlive(), true);
      const siteRes = engine.query('https://site42.example/anything', '', { pageOnly: true });
      assert.ok(siteRes && siteRes.rows.some((r) => r.numericId === 42));
      const searchRes = engine.query(null, 'longitem 9999', { limit: 10 });
      assert.ok(searchRes && searchRes.rows[0]?.numericId === 9999);
    } finally {
      engine.wipe();
    }
  });
});

describe('Review-9 #1: lock race across all pause points and all lock paths', () => {
  async function setupUnlockedController(opts?: {
    onLocalGet?: (keys: string[]) => Promise<void> | void;
    onLoadAssets?: () => Promise<void> | void;
    networkFetch?: typeof fetch;
  }) {
    const { ext, localData, sessionData } = makeFakeExt();
    const userKey: UnwrappedUserKey = { version: 1, rawKey: new Uint8Array(64).fill(0x71) };
    const enc = (s: string) => encryptV1(utf8ToBytes(s), userKey.rawKey);
    const origLocalGet = ext.storage.local.get.bind(ext.storage.local);
    ext.storage.local.get = async (keys?: string | string[] | null) => {
      const list = !keys ? ['*'] : typeof keys === 'string' ? [keys] : keys;
      if (opts?.onLocalGet) await opts.onLocalGet(list);
      return origLocalGet(keys);
    };

    await ext.storage.local.set({
      [LOCAL_ACCOUNT]: {
        serverUrl: 'https://vw.example.test',
        email: 'u@example.test',
        kdf: { kdf: 0, iterations: 600000 },
        wrappedUserKey: '2.fake|fake|fake',
        deviceId: 'dev-lock-race',
        encryptedRefreshToken: null,
      },
      [LOCAL_SYNC_CACHE]: {
        syncedAt: 1000,
        ciphers: [
          {
            id: 'secret-login-1',
            type: 1,
            name: await enc('Bank Login'),
            login: { username: await enc('bob'), uris: [{ uri: await enc('https://bank.example/login') }] },
            deletedDate: null,
          },
        ],
      },
    });
    await ext.storage.session.set({
      userKeyB64: bytesToBase64(userKey.rawKey),
      userKeyVersion: 1,
      accessToken: 'tok-1',
      lockAt: Date.now() + 60_000,
      stayDuration: '4h',
      signInId: 'si-race-1',
    });

    const wasmBytes = fs.readFileSync(WASM_PATH);
    const pslBytes = new Uint8Array(fs.readFileSync(PSL_BIN_PATH));
    const controller = createBackgroundController(ext, opts?.networkFetch ?? fetch, {
      coreAssetLoader: async () => {
        if (opts?.onLoadAssets) await opts.onLoadAssets();
        return { wasmBytes, pslBytes };
      },
    });
    return { ext, localData, sessionData, controller };
  }

  type LockPath =
    | 'lock-button'
    | 'timer'
    | 'late-refused-session'
    | 'cancel-signin'
    | 'sign-out'
    | 'switch-account'
    | 'reset';

  async function triggerLockPath(
    pathName: LockPath,
    controller: ReturnType<typeof createBackgroundController>,
    ext: WebExtApi,
  ) {
    switch (pathName) {
      case 'lock-button':
        await controller.handleMessage({ type: 'lock' });
        break;
      case 'timer':
        await ext.storage.session.set({ lockAt: Date.now() - 1000 });
        await controller.handleAlarm(ALARM_AUTOLOCK);
        break;
      case 'late-refused-session':
        await controller.handleMessage({ type: 'sync' });
        break;
      case 'cancel-signin':
        await controller.handleMessage({ type: 'cancelSignIn', mode: 'unlock', signInId: 'si-race-1' });
        break;
      case 'sign-out':
        await controller.handleMessage({ type: 'signOut' });
        break;
      case 'switch-account':
        await controller.handleMessage({ type: 'cancelSignIn', mode: 'connect', signInId: 'si-race-1' });
        break;
      case 'reset':
        await controller.handleMessage({ type: 'resetLocal' });
        break;
    }
  }

  const refusedFetch: typeof fetch = async () =>
    new Response(JSON.stringify({ error: 'invalid_grant' }), {
      status: 401,
      headers: { 'Content-Type': 'application/json' },
    });

  it('blocks every lock path landing right after the queue step (between enqueueWrite and coreIndex.query)', async () => {
    if (!requireWasmIfCi()) return;
    const paths: LockPath[] = [
      'lock-button',
      'timer',
      'late-refused-session',
      'cancel-signin',
      'sign-out',
      'switch-account',
      'reset',
    ];
    for (const p of paths) {
      const { ext, controller } = await setupUnlockedController({ networkFetch: refusedFetch });
      const origQuery = controller.coreIndex.query.bind(controller.coreIndex);
      let fired = false;
      controller.coreIndex.query = async (params) => {
        if (!fired) {
          fired = true;
          await triggerLockPath(p, controller, ext);
        }
        return origQuery(params);
      };

      const res = await controller.handleCoreQuery({
        type: 'queryCore',
        pageUrl: 'https://bank.example/login',
        pageOnly: true,
      });
      assert.equal(res.coreAvailable, false, `${p}: must not return coreAvailable=true after lock`);
      assert.equal(res.reason, 'locked', `${p}: expected reason='locked', got ${res.reason}`);
      assert.deepEqual(res.matches, [], `${p}: must return no matches`);
      assert.equal(controller.coreIndex.hasActiveInstance(), false, `${p}: must leave no live index`);
    }
  });

  it('blocks lock landing at every pause point: after key read, during loading, during decryption, before install', async () => {
    if (!requireWasmIfCi()) return;

    // 1. After key read (inside enqueueWrite, before snapshot is returned)
    {
      let fired = false;
      let ctrlRef: ReturnType<typeof createBackgroundController> | null = null;
      const { controller } = await setupUnlockedController({
        onLocalGet: async () => {
          if (!fired && ctrlRef) {
            fired = true;
            // Lock clears session outside the queue while enqueueWrite is mid-flight!
            void ctrlRef.handleMessage({ type: 'lock' });
            await new Promise((r) => setTimeout(r, 5));
          }
        },
      });
      ctrlRef = controller;
      const res = await controller.handleCoreQuery({
        type: 'queryCore',
        pageUrl: 'https://bank.example/login',
        pageOnly: true,
      });
      assert.equal(res.coreAvailable, false, 'after-key-read: must not succeed');
      assert.equal(res.reason, 'locked', `after-key-read: expected locked, got ${res.reason}`);
      assert.deepEqual(res.matches, []);
      assert.equal(controller.coreIndex.hasActiveInstance(), false);
    }

    // 2. During loading (inside coreAssetLoader)
    {
      let ctrlRef: ReturnType<typeof createBackgroundController> | null = null;
      const { controller } = await setupUnlockedController({
        onLoadAssets: async () => {
          await ctrlRef!.handleMessage({ type: 'lock' });
        },
      });
      ctrlRef = controller;
      const res = await controller.handleCoreQuery({
        type: 'queryCore',
        pageUrl: 'https://bank.example/login',
        pageOnly: true,
      });
      assert.equal(res.coreAvailable, false);
      assert.equal(res.reason, 'locked');
      assert.deepEqual(res.matches, []);
      assert.equal(controller.coreIndex.hasActiveInstance(), false);
    }

    // 3. During decryption (inside crypto.subtle.decrypt)
    {
      const { controller } = await setupUnlockedController();
      const origDecrypt = crypto.subtle.decrypt.bind(crypto.subtle);
      let fired = false;
      crypto.subtle.decrypt = (async (...args: Parameters<typeof crypto.subtle.decrypt>) => {
        if (!fired) {
          fired = true;
          await controller.handleMessage({ type: 'lock' });
        }
        return origDecrypt(...args);
      }) as typeof crypto.subtle.decrypt;
      try {
        const res = await controller.handleCoreQuery({
          type: 'queryCore',
          pageUrl: 'https://bank.example/login',
          pageOnly: true,
        });
        assert.equal(fired, true, 'during-decryption: decrypt hook must have fired');
        assert.equal(res.coreAvailable, false);
        assert.equal(res.reason, 'locked');
        assert.deepEqual(res.matches, []);
        assert.equal(controller.coreIndex.hasActiveInstance(), false);
      } finally {
        crypto.subtle.decrypt = origDecrypt;
      }
    }

    // 4. Before install (inside WebAssembly.instantiate, right before buildIndex & install)
    {
      const { controller } = await setupUnlockedController();
      const origInstantiate = WebAssembly.instantiate.bind(WebAssembly);
      let fired = false;
      (WebAssembly as unknown as { instantiate: typeof WebAssembly.instantiate }).instantiate = (async (
        ...args: unknown[]
      ) => {
        const result = await (origInstantiate as (...a: unknown[]) => Promise<unknown>)(...args);
        if (!fired) {
          fired = true;
          await controller.handleMessage({ type: 'lock' });
        }
        return result;
      }) as typeof WebAssembly.instantiate;
      try {
        const res = await controller.handleCoreQuery({
          type: 'queryCore',
          pageUrl: 'https://bank.example/login',
          pageOnly: true,
        });
        assert.equal(fired, true, 'before-install: instantiate hook must have fired');
        assert.equal(res.coreAvailable, false);
        assert.equal(res.reason, 'locked');
        assert.deepEqual(res.matches, []);
        assert.equal(controller.coreIndex.hasActiveInstance(), false);
      } finally {
        (WebAssembly as unknown as { instantiate: typeof WebAssembly.instantiate }).instantiate = origInstantiate;
      }
    }
  });
});

describe('Review-9 #2: WASM trap reports reason failed (not locked), including with a second query', () => {
  it('drops instance without bumping lockWipeGen so trap returns failed', async () => {
    if (!requireWasmIfCi()) return;
    const { ext } = makeFakeExt();
    const userKey: UnwrappedUserKey = { version: 1, rawKey: new Uint8Array(64).fill(0x72) };
    const enc = (s: string) => encryptV1(utf8ToBytes(s), userKey.rawKey);

    await ext.storage.local.set({
      [LOCAL_ACCOUNT]: {
        serverUrl: 'https://vw.example.test',
        email: 'u@example.test',
        kdf: { kdf: 0, iterations: 600000 },
        wrappedUserKey: '2.fake|fake|fake',
        deviceId: 'dev-trap',
        encryptedRefreshToken: null,
      },
      [LOCAL_SYNC_CACHE]: {
        syncedAt: 1000,
        ciphers: [
          {
            id: 'trap-item-1',
            type: 1,
            name: await enc('Trap Item'),
            login: { username: await enc('u'), uris: [{ uri: await enc('https://trap.example/') }] },
            deletedDate: null,
          },
        ],
      },
    });
    await ext.storage.session.set({
      userKeyB64: bytesToBase64(userKey.rawKey),
      userKeyVersion: 1,
      lockAt: Date.now() + 60_000,
      stayDuration: '4h',
    });

    const wasmBytes = fs.readFileSync(WASM_PATH);
    const pslBytes = new Uint8Array(fs.readFileSync(PSL_BIN_PATH));
    const controller = createBackgroundController(ext, fetch, {
      coreAssetLoader: async () => ({ wasmBytes, pslBytes }),
    });

    // Warm up the index
    const warm = await controller.handleCoreQuery({ type: 'queryCore', query: 'trap' });
    assert.equal(warm.coreAvailable, true);
    const eng = controller.coreIndex.getEngineForTest() as unknown as {
      exports: { nk_query: (...a: unknown[]) => number };
    };
    assert.ok(eng && eng.exports);

    // Force a real WASM trap inside eng.query() (WebAssembly.Instance.exports is frozen, so clone it)
    eng.exports = {
      ...eng.exports,
      nk_query: () => {
        throw new WebAssembly.RuntimeError('unreachable');
      },
    };

    const [r1, r2] = await Promise.all([
      controller.handleCoreQuery({ type: 'queryCore', query: 'trap' }),
      controller.handleCoreQuery({ type: 'queryCore', pageUrl: 'https://trap.example/', pageOnly: true }),
    ]);

    assert.equal(r1.coreAvailable, false);
    assert.equal(r1.reason, 'failed', `Expected trap to report reason='failed', got ${r1.reason}`);
    assert.deepEqual(r1.matches, []);
    // Second query must never see 'locked' either (either 'failed' on the same trapped instance or rebuilt 'coreAvailable: true')
    assert.notEqual(r2.reason, 'locked', `Second concurrent query must not be misreported as locked`);
  });
});

describe('Review-9 #4: memory stays flat over 2,000 queries on 10,000 items', () => {
  it('runs 2,000 searches on 10,000 items without growing WASM memory or trapping', async () => {
    if (!requireWasmIfCi()) return;
    const engine = await CoreEngine.create(
      fs.readFileSync(WASM_PATH),
      new Uint8Array(fs.readFileSync(PSL_BIN_PATH)),
    );
    try {
      const items: CoreItemInput[] = Array.from({ length: 10_000 }, (_, i) => ({
        numericId: i,
        name: `Service ${i} Account`,
        username: `user${i}@example.test`,
        noSiteMatch: false,
        uris: [{ parsed: parseSavedUri(`https://svc${i % 200}.example/login`), matchType: MATCH_BASE_DOMAIN }],
      }));
      assert.equal(engine.buildIndex(items), true);

      const queries = ['service', 'account', 'user1', 'service 500', 'svc42'];
      // Warmup
      for (let i = 0; i < 20; i++) {
        const r = engine.query('https://svc42.example/login', queries[i % queries.length]!, {
          pageFirst: true,
          limit: 50,
        });
        assert.ok(r && r.totalMatched > 0);
      }

      const memBefore = engine.getMemoryBufferForTest()!.byteLength;
      for (let i = 0; i < 2000; i++) {
        const r = engine.query('https://svc42.example/login', queries[i % queries.length]!, {
          pageFirst: true,
          limit: 50,
        });
        assert.ok(r !== null, `Query ${i} failed or trapped`);
        assert.equal(engine.isAlive(), true, `Engine trapped on query ${i}`);
      }
      const memAfter = engine.getMemoryBufferForTest()!.byteLength;
      assert.equal(
        memAfter,
        memBefore,
        `WASM linear memory grew across 2,000 queries: ${memBefore} -> ${memAfter} bytes`,
      );
    } finally {
      engine.wipe();
    }
  });
});

describe('Review-9 #5: direct unit tests for parsePageUrl and parseSavedUri', () => {
  it('returns exact expected parts for tricky URLs without relying on the reference', () => {
    // user:1234@evil.test
    assert.equal(parsePageUrl('user:1234@evil.test'), null);
    assert.equal(parseSavedUri('user:1234@evil.test'), null);
    assert.deepEqual(parsePageUrl('https://user:1234@evil.test/login?a=1#h'), {
      scheme: SCHEME_HTTPS,
      host: 'evil.test',
      port: 0,
      pathQuery: '/login?a=1',
      hash: '#h',
    });
    assert.deepEqual(parseSavedUri('https://user:1234@evil.test/login?a=1#h'), {
      scheme: SCHEME_HTTPS,
      host: 'evil.test',
      port: 0,
      pathQuery: '/login?a=1',
      hash: '#h',
    });

    // http:evil.test
    assert.deepEqual(parsePageUrl('http:evil.test'), {
      scheme: SCHEME_HTTP,
      host: 'evil.test',
      port: 0,
      pathQuery: '/',
      hash: '',
    });
    assert.equal(parseSavedUri('http:evil.test'), null);

    // //evil.test
    assert.equal(parsePageUrl('//evil.test'), null);
    assert.equal(parseSavedUri('//evil.test'), null);

    // IPv6 with port
    assert.deepEqual(parsePageUrl('http://[::1]:8080/path?q=1#frag'), {
      scheme: SCHEME_HTTP,
      host: '[::1]',
      port: 8080,
      pathQuery: '/path?q=1',
      hash: '#frag',
    });
    assert.deepEqual(parsePageUrl('https://[2001:db8::1]:443/'), {
      scheme: SCHEME_HTTPS,
      host: '[2001:db8::1]',
      port: 0,
      pathQuery: '/',
      hash: '',
    });
    assert.deepEqual(parseSavedUri('[::1]:8080/login'), {
      scheme: SCHEME_HTTPS,
      host: '[::1]',
      port: 8080,
      pathQuery: '/login',
      hash: '',
    });

    // Mixed-case IDN with trailing dot
    assert.deepEqual(parsePageUrl('https://Bücher.EXAMPLE.de./Path?X=1'), {
      scheme: SCHEME_HTTPS,
      host: 'xn--bcher-kva.example.de.',
      port: 0,
      pathQuery: '/Path?X=1',
      hash: '',
    });
    assert.deepEqual(parseSavedUri('Bücher.EXAMPLE.de./Path?X=1'), {
      scheme: SCHEME_HTTPS,
      host: 'xn--bcher-kva.example.de.',
      port: 0,
      pathQuery: '/Path?X=1',
      hash: '',
    });
  });
});

describe('clearSessionRaw lock-window refusal', () => {
  function deferred<T = void>() {
    let resolve!: (v: T) => void;
    let reject!: (e: unknown) => void;
    const promise = new Promise<T>((res, rej) => {
      resolve = res;
      reject = rej;
    });
    return { promise, resolve, reject };
  }

  type LockPath =
    | 'lock-button'
    | 'sign-out'
    | 'switch-account'
    | 'reset'
    | 'timer'
    | 'cancel-signin'
    | 'late-refused-session';

  async function triggerLockPath(
    pathName: LockPath,
    controller: ReturnType<typeof createBackgroundController>,
    ext: WebExtApi,
  ): Promise<unknown> {
    switch (pathName) {
      case 'lock-button':
        return controller.handleMessage({ type: 'lock' });
      case 'sign-out':
        return controller.handleMessage({ type: 'signOut' });
      case 'switch-account':
        return controller.handleMessage({ type: 'cancelSignIn', mode: 'connect', signInId: 'si-cw-1' });
      case 'reset':
        return controller.handleMessage({ type: 'resetLocal' });
      case 'timer':
        await ext.storage.session.set({ lockAt: Date.now() - 1000 });
        return controller.handleAlarm(ALARM_AUTOLOCK);
      case 'cancel-signin':
        return controller.handleMessage({ type: 'cancelSignIn', mode: 'unlock', signInId: 'si-cw-1' });
      case 'late-refused-session':
        return controller.handleMessage({ type: 'sync' });
    }
  }

  const refusedFetch: typeof fetch = async () =>
    new Response(JSON.stringify({ error: 'invalid_grant' }), {
      status: 401,
      headers: { 'Content-Type': 'application/json' },
    });

  const offlineFetch: typeof fetch = async () => {
    throw new TypeError('offline');
  };

  async function setupUnlockable(opts?: {
    password?: string;
    networkFetch?: typeof fetch;
    onLoadAssets?: () => Promise<void>;
  }) {
    const { ext, localData, sessionData } = makeFakeExt();
    const password = opts?.password ?? 'pw-clear-window-123';
    const kdf = { kdf: 0 as const, iterations: 600000 };
    const mk = await deriveMasterKey(password, 'u@example.test', kdf);
    const stretched = await stretchMasterKey(mk);
    const userKey: UnwrappedUserKey = { version: 1, rawKey: new Uint8Array(64).fill(0x5a) };
    const wrappedUserKey = await encryptV1(userKey.rawKey, stretched);
    const enc = (s: string) => encryptV1(utf8ToBytes(s), userKey.rawKey);

    await ext.storage.local.set({
      [LOCAL_ACCOUNT]: {
        serverUrl: 'https://vw.example.test',
        email: 'u@example.test',
        kdf,
        wrappedUserKey,
        deviceId: 'dev-clear-window',
        encryptedRefreshToken: null,
      },
      [LOCAL_SYNC_CACHE]: {
        syncedAt: 1000,
        ciphers: [
          {
            id: 'secret-cw-1',
            type: 1,
            name: await enc('Bank Login'),
            login: { username: await enc('alice'), uris: [{ uri: await enc('https://bank.example/login') }] },
            deletedDate: null,
          },
        ],
      },
    });
    await ext.storage.session.set({
      userKeyB64: bytesToBase64(userKey.rawKey),
      userKeyVersion: 1,
      accessToken: 'tok-cw-1',
      lockAt: Date.now() + 60_000,
      stayDuration: '4h',
      signInId: 'si-cw-1',
    });

    const wasmBytes = fs.readFileSync(WASM_PATH);
    const pslBytes = new Uint8Array(fs.readFileSync(PSL_BIN_PATH));
    let assetLoads = 0;
    const controller = createBackgroundController(ext, opts?.networkFetch ?? refusedFetch, {
      coreAssetLoader: async () => {
        assetLoads++;
        if (opts?.onLoadAssets) await opts.onLoadAssets();
        return { wasmBytes, pslBytes };
      },
    });
    return {
      ext,
      localData,
      sessionData,
      controller,
      password,
      userKey,
      getAssetLoads: () => assetLoads,
    };
  }

  const allPaths: LockPath[] = [
    'lock-button',
    'sign-out',
    'switch-account',
    'reset',
    'timer',
    'cancel-signin',
    'late-refused-session',
  ];
  const holdsQueuePaths = new Set<LockPath>([
    'switch-account',
    'timer',
    'cancel-signin',
    'late-refused-session',
  ]);

  it('refuses queries with locked while session.clear is held open across all 7 lock paths', async () => {
    if (!requireWasmIfCi()) return;
    for (const p of allPaths) {
      const { ext, sessionData, controller, getAssetLoads } = await setupUnlockable();
      const origClear = ext.storage.session.clear.bind(ext.storage.session);
      const origRemove = ext.storage.session.remove.bind(ext.storage.session);
      const entered = deferred();
      const release = deferred();
      let clearCalls = 0;
      ext.storage.session.clear = async () => {
        if (++clearCalls === 1) {
          entered.resolve();
          await release.promise;
        }
        await origClear();
      };
      ext.storage.session.remove = async (keys: string | string[]) => {
        const list = Array.isArray(keys) ? keys : [keys];
        if (list.includes('userKeyB64') && ++clearCalls === 1) {
          entered.resolve();
          await release.promise;
        }
        await origRemove(keys);
      };

      const lockPromise = triggerLockPath(p, controller, ext);
      await entered.promise;

      // Key is STILL in storage.session because session.clear is paused.
      assert.ok(sessionData.has('userKeyB64'), `${p}: expected session key still present during paused clear`);

      const qPromise = controller.handleCoreQuery({
        type: 'queryCore',
        pageUrl: 'https://bank.example/login',
        pageOnly: true,
      });

      let q;
      if (holdsQueuePaths.has(p)) {
        // Inside-queue lock paths hold enqueueWrite; query is started mid-clear, then released.
        await new Promise((r) => setTimeout(r, 10));
        release.resolve();
        await lockPromise;
        q = await qPromise;
      } else {
        // Outside-queue paths must refuse immediately while session.clear is still paused.
        q = await qPromise;
        release.resolve();
        await lockPromise;
      }
      assert.equal(q.coreAvailable, false, `${p}: must refuse while session.clear is in flight`);
      assert.equal(q.reason, 'locked', `${p}: expected reason='locked', got ${q.reason}`);
      assert.deepEqual(q.matches, [], `${p}: must return no matches`);
      assert.equal(getAssetLoads(), 0, `${p}: must not load assets or retry during clear`);
      assert.equal(controller.coreIndex.hasActiveInstance(), false, `${p}: must leave no live index`);
    }
  });

  it('refuses queries with locked while fallback session.remove is held open across all 7 lock paths', async () => {
    if (!requireWasmIfCi()) return;
    for (const p of allPaths) {
      const { ext, sessionData, controller, getAssetLoads } = await setupUnlockable();
      const origRemove = ext.storage.session.remove.bind(ext.storage.session);
      const entered = deferred();
      const release = deferred();
      let removeCalls = 0;
      // Make session.clear fail without removing the key so clearSessionRaw enters fallback remove.
      ext.storage.session.clear = async () => {
        throw new Error('clear failed');
      };
      ext.storage.session.remove = async (keys: string | string[]) => {
        const list = Array.isArray(keys) ? keys : [keys];
        if (list.includes('userKeyB64') && ++removeCalls === 1) {
          entered.resolve();
          await release.promise;
        }
        await origRemove(keys);
      };

      const lockPromise = triggerLockPath(p, controller, ext);
      await entered.promise;

      assert.ok(sessionData.has('userKeyB64'), `${p}: expected session key still present during fallback remove`);

      const qPromise = controller.handleCoreQuery({
        type: 'queryCore',
        pageUrl: 'https://bank.example/login',
        pageOnly: true,
      });

      let q;
      if (holdsQueuePaths.has(p)) {
        await new Promise((r) => setTimeout(r, 10));
        release.resolve();
        await lockPromise;
        q = await qPromise;
      } else {
        q = await qPromise;
        release.resolve();
        await lockPromise;
      }
      assert.equal(q.coreAvailable, false, `${p}: must refuse while fallback session.remove is in flight`);
      assert.equal(q.reason, 'locked', `${p}: expected reason='locked', got ${q.reason}`);
      assert.deepEqual(q.matches, [], `${p}: must return no matches`);
      assert.equal(getAssetLoads(), 0, `${p}: must not load assets or retry during fallback remove`);
      assert.equal(controller.coreIndex.hasActiveInstance(), false, `${p}: must leave no live index`);
    }
  });

  it('stops an in-flight build via checkValid as soon as clearSessionRaw starts, and re-wipes on throw', async () => {
    if (!requireWasmIfCi()) return;

    // In-flight build stopped while session.clear is held open
    {
      const loadEntered = deferred();
      const loadRelease = deferred();
      const { ext, controller } = await setupUnlockable({
        onLoadAssets: async () => {
          loadEntered.resolve();
          await loadRelease.promise;
        },
      });
      const origRemove = ext.storage.session.remove.bind(ext.storage.session);
      const clearEntered = deferred();
      const clearRelease = deferred();
      ext.storage.session.remove = async (keys: string | string[]) => {
        const list = Array.isArray(keys) ? keys : [keys];
        if (list.includes('userKeyB64')) {
          clearEntered.resolve();
          await clearRelease.promise;
        }
        await origRemove(keys);
      };

      const qPromise = controller.handleCoreQuery({
        type: 'queryCore',
        pageUrl: 'https://bank.example/login',
        pageOnly: true,
      });
      await loadEntered.promise;

      const lockPromise = controller.handleMessage({ type: 'lock' });
      await clearEntered.promise;

      // Release build while session.clear is STILL paused — checkValid must refuse with locked.
      loadRelease.resolve();
      const q = await qPromise;
      assert.equal(q.coreAvailable, false);
      assert.equal(q.reason, 'locked');
      assert.deepEqual(q.matches, []);
      assert.equal(controller.coreIndex.hasActiveInstance(), false);

      clearRelease.resolve();
      await lockPromise;
    }

    // Re-wipe on throw inside clearSessionRaw, keep refusing, and do not stick clearingCount
    {
      const { ext, sessionData, controller, password } = await setupUnlockable({ networkFetch: offlineFetch });
      const origClear = ext.storage.session.clear.bind(ext.storage.session);
      const origRemove = ext.storage.session.remove.bind(ext.storage.session);
      let wipeCalls = 0;
      const origWipe = controller.coreIndex.wipeAndInvalidate.bind(controller.coreIndex);
      controller.coreIndex.wipeAndInvalidate = () => {
        wipeCalls++;
        origWipe();
      };
      let throwOnce = true;
      let removeCalls = 0;
      ext.storage.session.clear = async () => {
        if (throwOnce) throw new Error('clear failed');
        await origClear();
      };
      ext.storage.session.remove = (keys: string | string[]) => {
        const list = Array.isArray(keys) ? keys : [keys];
        if (throwOnce && list.includes('userKeyB64')) {
          if (++removeCalls === 1) return Promise.reject(new Error('first remove failed'));
          throwOnce = false;
          throw new Error('sync boom inside clearSessionRaw');
        }
        return origRemove(keys);
      };

      await controller.handleMessage({ type: 'lock' }).catch(() => {});
      assert.equal(throwOnce, false, 'sync throw inside clearSessionRaw must have fired');
      assert.ok(wipeCalls >= 2, `expected wipe before clear and again in finally, got ${wipeCalls}`);
      assert.ok(sessionData.has('userKeyB64'), 'key still present after thrown clearSessionRaw');

      const qRefused = await controller.handleCoreQuery({
        type: 'queryCore',
        pageUrl: 'https://bank.example/login',
        pageOnly: true,
      });
      assert.equal(qRefused.coreAvailable, false);
      assert.equal(qRefused.reason, 'locked');

      // Expire the stuck session so unlock writes a fresh key and clears clearFailed.
      await ext.storage.session.set({ lockAt: Date.now() - 1000 });
      const u = await controller.handleMessage({
        type: 'unlock',
        masterPassword: password,
        stayDuration: '4h',
      });
      assert.equal(u.ok, true, `unlock after throw failed: ${JSON.stringify(u)}`);
      const q = await controller.handleCoreQuery({
        type: 'queryCore',
        pageUrl: 'https://bank.example/login',
        pageOnly: true,
      });
      assert.equal(q.coreAvailable, true, `core should work after unlock, got ${q.reason}`);
      assert.equal(q.matches[0]?.id, 'secret-cw-1');
    }
  });

  it('keeps refusing with locked when session key cannot be removed, until next successful unlock', async () => {
    if (!requireWasmIfCi()) return;
    const { ext, sessionData, controller, password } = await setupUnlockable({ networkFetch: offlineFetch });
    const origClear = ext.storage.session.clear.bind(ext.storage.session);
    const origRemove = ext.storage.session.remove.bind(ext.storage.session);
    const origSet = ext.storage.session.set.bind(ext.storage.session);
    let failRemoval = true;

    ext.storage.session.clear = async () => {
      if (failRemoval) throw new Error('clear blocked');
      await origClear();
    };
    ext.storage.session.remove = async (keys: string | string[]) => {
      if (failRemoval) throw new Error('remove blocked');
      await origRemove(keys);
    };
    ext.storage.session.set = async (items: Record<string, unknown>) => {
      if (failRemoval && 'userKeyB64' in items && items.userKeyB64 === null) {
        throw new Error('null overwrite blocked');
      }
      await origSet(items);
    };

    const lockRes = await controller.handleMessage({ type: 'lock' });
    assert.equal(lockRes.ok, false, 'lock must report failure when key cannot be removed');
    assert.ok(sessionData.has('userKeyB64'), 'key still present after failed clear');

    const qWhileStuck = await controller.handleCoreQuery({
      type: 'queryCore',
      pageUrl: 'https://bank.example/login',
      pageOnly: true,
    });
    assert.equal(qWhileStuck.coreAvailable, false, 'must keep refusing after failed clear');
    assert.equal(qWhileStuck.reason, 'locked', `expected locked, got ${qWhileStuck.reason}`);
    assert.deepEqual(qWhileStuck.matches, []);

    // Even once storage stops throwing and a subsequent lock succeeds, keep refusing until unlock/sign-in.
    failRemoval = false;
    await origClear();
    await ext.storage.session.set({ lockAt: Date.now() - 1000 });
    const unlockRes = await controller.handleMessage({
      type: 'unlock',
      masterPassword: password,
      stayDuration: '4h',
    });
    assert.equal(unlockRes.ok, true, `unlock failed: ${JSON.stringify(unlockRes)}`);

    const qAfterUnlock = await controller.handleCoreQuery({
      type: 'queryCore',
      pageUrl: 'https://bank.example/login',
      pageOnly: true,
    });
    assert.equal(qAfterUnlock.coreAvailable, true, `expected coreAvailable after unlock, got ${qAfterUnlock.reason}`);
    assert.equal(qAfterUnlock.matches[0]?.id, 'secret-cw-1');
  });

  it('keeps refusing across overlapping locks until both finish, and handles 50 lock/unlock/query cycles cleanly', async () => {
    if (!requireWasmIfCi()) return;

      // Overlapping locks: key still visible while lock #2 is paused in session.clear
    {
      const { ext, controller, password, userKey } = await setupUnlockable({ networkFetch: offlineFetch });
      const origRemove = ext.storage.session.remove.bind(ext.storage.session);
      const enter1 = deferred();
      const enter2 = deferred();
      const release1 = deferred();
      const release2 = deferred();
      let calls = 0;

      ext.storage.session.remove = async (keys: string | string[]) => {
        const list = Array.isArray(keys) ? keys : [keys];
        if (!list.includes('userKeyB64')) return origRemove(keys);
        const n = ++calls;
        if (n === 1) {
          enter1.resolve();
          await release1.promise;
          await origRemove(keys);
        } else if (n === 2) {
          enter2.resolve();
          await release2.promise;
          await origRemove(keys);
        } else {
          await origRemove(keys);
        }
      };

      const lock1 = controller.handleMessage({ type: 'lock' });
      await enter1.promise;
      const lock2 = controller.handleMessage({ type: 'lock' });
      await enter2.promise;

      release1.resolve();
      await lock1;

      // Put key back transiently while lock #2 is still in flight; clearingCount must stay > 0 and refuse.
      await ext.storage.session.set({
        userKeyB64: bytesToBase64(userKey.rawKey),
        userKeyVersion: 1,
        lockAt: Date.now() + 60_000,
      });
      const qMid = await controller.handleCoreQuery({
        type: 'queryCore',
        pageUrl: 'https://bank.example/login',
        pageOnly: true,
      });
      assert.equal(qMid.coreAvailable, false);
      assert.equal(qMid.reason, 'locked');

      release2.resolve();
      await lock2;

      const u = await controller.handleMessage({
        type: 'unlock',
        masterPassword: password,
        stayDuration: '4h',
      });
      assert.equal(u.ok, true);
      const qOk = await controller.handleCoreQuery({
        type: 'queryCore',
        pageUrl: 'https://bank.example/login',
        pageOnly: true,
      });
      assert.equal(qOk.coreAvailable, true);
      assert.equal(qOk.matches[0]?.id, 'secret-cw-1');
    }

    // 50 lock -> unlock -> query cycles
    {
      const { controller, password } = await setupUnlockable({ networkFetch: offlineFetch });
      for (let i = 0; i < 50; i++) {
        const l = await controller.handleMessage({ type: 'lock' });
        assert.equal(l.ok, true, `cycle ${i}: lock failed`);
        const ql = await controller.handleCoreQuery({
          type: 'queryCore',
          pageUrl: 'https://bank.example/login',
          pageOnly: true,
        });
        assert.equal(ql.coreAvailable, false, `cycle ${i}: expected locked`);
        assert.equal(ql.reason, 'locked', `cycle ${i}: expected reason locked`);

        const u = await controller.handleMessage({
          type: 'unlock',
          masterPassword: password,
          stayDuration: '4h',
        });
        assert.equal(u.ok, true, `cycle ${i}: unlock failed`);
        const qu = await controller.handleCoreQuery({
          type: 'queryCore',
          pageUrl: 'https://bank.example/login',
          pageOnly: true,
        });
        assert.equal(qu.coreAvailable, true, `cycle ${i}: expected coreAvailable after unlock`);
        assert.equal(qu.matches[0]?.id, 'secret-cw-1', `cycle ${i}: expected match`);
      }
    }
  });
});
