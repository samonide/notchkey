import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { describe, it } from 'node:test';
import { createBackgroundController } from '../src/background/controller.js';
import { CoreEngine } from '../src/core/engine.js';
import {
  MATCH_BASE_DOMAIN,
  normalizeMatchType,
  parseSavedUri,
  STRENGTH_BASE_DOMAIN,
  STRENGTH_HOST,
} from '../src/core/url-parts.js';
import type { CoreItemInput } from '../src/core/wire.js';
import { bytesToBase64, utf8ToBytes } from '../src/crypto/bytes.js';
import { encryptV1 } from '../src/crypto/enc-v1.js';
import { decryptVaultForCore, type RawCipher } from '../src/crypto/vault.js';
import type { WebExtApi } from '../src/platform/ext.js';
import { LOCAL_ACCOUNT, LOCAL_SYNC_CACHE } from '../src/platform/storage-keys.js';
import { loadReferencePsl, refQuery, type RefItem } from './core-reference.js';

const ROOT = path.resolve(import.meta.dirname, '..', '..');
const PSL_DAT_PATH = path.join(ROOT, 'core', 'psl', 'public_suffix_list.dat');
const WASM_PATH = path.join(ROOT, 'out', 'core', 'notchkey_core.wasm');
const PSL_BIN_PATH = path.join(ROOT, 'out', 'core', 'psl.bin');

const refPsl = loadReferencePsl(PSL_DAT_PATH);
const hasWasm = fs.existsSync(WASM_PATH) && fs.existsSync(PSL_BIN_PATH);

function requireWasmIfCi(): boolean {
  if (hasWasm) return true;
  if (process.env.CI === 'true') {
    assert.fail(`Missing built WASM/PSL artifacts in CI: ${WASM_PATH}, ${PSL_BIN_PATH}`);
  }
  return false;
}

function toCoreItems(items: RefItem[]): CoreItemInput[] {
  return items.map((it) => ({
    numericId: it.numericId,
    name: it.name,
    username: it.username,
    noSiteMatch: Boolean(it.noSiteMatch),
    uris: it.uris.map((u) => ({
      parsed: parseSavedUri(u.uri),
      matchType: normalizeMatchType(u.match),
    })),
  }));
}

function createFakeExt(): WebExtApi {
  const localData = new Map<string, unknown>();
  const sessionData = new Map<string, unknown>();

  const makeArea = (store: Map<string, unknown>) => ({
    async get(keys?: string | string[] | Record<string, unknown> | null) {
      if (!keys) return Object.fromEntries(store.entries());
      const list = typeof keys === 'string' ? [keys] : Array.isArray(keys) ? keys : Object.keys(keys);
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

  return {
    storage: {
      local: makeArea(localData),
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
}

describe('Search ranking, Unicode, empty & long queries (Blood WASM == TS reference)', () => {
  const items: RefItem[] = [
    { numericId: 1, name: 'GitHub', username: 'dev@example.test', uris: [{ uri: 'https://github.com' }] },
    { numericId: 2, name: 'My GitHub Work', username: 'alice@corp.test', uris: [{ uri: 'https://corp.test' }] },
    { numericId: 3, name: 'Supergithub Portal', username: 'bob@example.test', uris: [{ uri: 'https://portal.test' }] },
    { numericId: 4, name: 'Cloud Account', username: 'github-admin@ops.test', uris: [{ uri: 'https://cloud.test' }] },
    { numericId: 5, name: 'Deploy Key', username: 'ops', uris: [{ uri: 'https://api.github.com' }] },
    { numericId: 6, name: 'Café Banking', username: 'étoile', uris: [{ uri: 'https://bank.example.fr' }] },
    { numericId: 7, name: 'বাংলা ভল্ট', username: 'ব্যবহারকারী', uris: [{ uri: 'https://bangla.example.bd' }] },
    { numericId: 8, name: '🔑 Primary Vault', username: 'keymaster', uris: [{ uri: 'https://vault.example.test' }] },
    { numericId: 9, name: 'Alpha', username: 'u2', uris: [{ uri: 'https://a.test' }] },
    { numericId: 10, name: 'Alpha', username: 'u1', uris: [{ uri: 'https://b.test' }] },
  ];

  it('orders name start > word start > inside > username > host, handles ties, multi-word, Unicode, empty & long queries', async () => {
    if (!requireWasmIfCi()) return;
    const engine = await CoreEngine.create(
      fs.readFileSync(WASM_PATH),
      new Uint8Array(fs.readFileSync(PSL_BIN_PATH)),
    );
    try {
      assert.equal(engine.buildIndex(toCoreItems(items)), true);

      // Single word: name start (1) > word start (2) > inside (3) > username (4) > host (5)
      const q1 = engine.query(null, 'GITHUB');
      assert.ok(q1);
      assert.deepEqual(
        q1.rows.map((r) => r.numericId),
        [1, 2, 3, 4, 5],
      );
      assert.deepEqual(q1.rows, refQuery(refPsl, items, null, 'GITHUB'));

      // Multi-word AND: all words must match
      const q2 = engine.query(null, 'github work');
      assert.ok(q2);
      assert.deepEqual(q2.rows.map((r) => r.numericId), [2]);
      assert.deepEqual(q2.rows, refQuery(refPsl, items, null, 'github work'));

      // Non-Latin: accents (case-insensitive), Bangla, emoji
      assert.deepEqual(engine.query(null, 'CAFÉ')?.rows.map((r) => r.numericId), [6]);
      assert.deepEqual(engine.query(null, 'বাংলা')?.rows.map((r) => r.numericId), [7]);
      assert.deepEqual(engine.query(null, '🔑')?.rows.map((r) => r.numericId), [8]);

      // Empty search returns all items in (name ASC, id ASC) order (ties: 9 before 10)
      const empty = engine.query(null, '');
      assert.ok(empty);
      assert.equal(empty.totalMatched, items.length);
      assert.deepEqual(empty.rows, refQuery(refPsl, items, null, ''));
      const idx9 = empty.rows.findIndex((r) => r.numericId === 9);
      const idx10 = empty.rows.findIndex((r) => r.numericId === 10);
      assert.ok(idx9 >= 0 && idx10 === idx9 + 1, 'Ties must break deterministically by id');

      // Page matches put first when pageFirst=true
      const pf = engine.query('https://github.com/login', '', { pageFirst: true });
      assert.ok(pf);
      assert.deepEqual(pf.rows, refQuery(refPsl, items, 'https://github.com/login', '', { pageFirst: true }));
      assert.equal(pf.rows[0]?.numericId, 1);
      assert.equal(pf.rows[0]?.siteStrength, STRENGTH_HOST);
      assert.equal(pf.rows[1]?.numericId, 5);
      assert.equal(pf.rows[1]?.siteStrength, STRENGTH_BASE_DOMAIN);

      // Long search (> 256 bytes) is truncated safely without error
      const longQuery = 'github ' + 'x'.repeat(500);
      const longRes = engine.query(null, longQuery);
      assert.ok(longRes);
      assert.deepEqual(longRes.rows, refQuery(refPsl, items, null, longQuery));
    } finally {
      engine.wipe();
    }
  });

  it('matches TS reference across 150 seeded random combined site+search queries', async () => {
    if (!requireWasmIfCi()) return;
    const seed = Number(process.env.TEST_SEARCH_SEED ?? 20261228);
    console.log(`  [seed] search+matching differential test seed = ${seed}`);
    let a = seed >>> 0;
    const rand = () => {
      a = (a + 0x6d2b79f5) >>> 0;
      let t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
    const pick = <T>(arr: readonly T[]): T => arr[Math.floor(rand() * arr.length)] as T;

    const words = ['work', 'personal', 'github', 'bank', 'mail', 'cloud', 'café', 'বাংলা', '🔑', 'ops', 'dev', 'app'];
    const hosts = ['github.com', 'api.github.com', 'a.github.io', 'b.github.io', 'shop.example.co.uk', 'mail.example.org'];
    const randItems: RefItem[] = [];
    for (let i = 0; i < 150; i++) {
      randItems.push({
        numericId: i + 1,
        name: `${pick(words)} ${pick(words)}-${i % 10}`,
        username: `${pick(words)}${i}@${pick(hosts)}`,
        noSiteMatch: rand() < 0.05,
        uris: [
          { uri: `https://${pick(hosts)}/p${i % 4}`, match: rand() < 0.7 ? MATCH_BASE_DOMAIN : 1 },
        ],
      });
    }

    const engine = await CoreEngine.create(
      fs.readFileSync(WASM_PATH),
      new Uint8Array(fs.readFileSync(PSL_BIN_PATH)),
    );
    try {
      assert.equal(engine.buildIndex(toCoreItems(randItems)), true);
      for (let q = 0; q < 150; q++) {
        const pageUrl = rand() < 0.7 ? `https://${pick(hosts)}/p${q % 4}` : null;
        const query =
          rand() < 0.2 ? '' : rand() < 0.5 ? pick(words) : `${pick(words)} ${pick(words)}`;
        const pageFirst = rand() < 0.5;
        const pageOnly = !pageFirst && rand() < 0.3;
        const expected = refQuery(refPsl, randItems, pageUrl, query, { pageFirst, pageOnly, limit: 50 });
        const actual = engine.query(pageUrl, query, { pageFirst, pageOnly, limit: 50 });
        assert.ok(actual);
        assert.deepEqual(
          actual.rows,
          expected,
          `Mismatch seed=${seed} q=${q} page=${pageUrl} query=${query}`,
        );
      }
    } finally {
      engine.wipe();
    }
  });
});

describe('Secret boundary & background lifecycle', () => {
  it('never passes passwords, notes, 2FA secrets, or keys into Blood WASM memory', async () => {
    if (!requireWasmIfCi()) return;
    const rawKey = crypto.randomBytes(64);
    const userKey = { version: 1 as const, rawKey: new Uint8Array(rawKey) };

    const markerPassword = 'SECRET_PASSWORD_MARKER_99118822';
    const markerNotes = 'SECRET_NOTES_MARKER_77336644';
    const markerTotp = 'JBSWY3DPEHPK3PXP_SECRET_TOTP_MARKER';

    const cipher: RawCipher = {
      id: 'item-secret-boundary-1',
      type: 1,
      name: await encryptV1(utf8ToBytes('Boundary Test Login'), userKey.rawKey),
      login: {
        username: await encryptV1(utf8ToBytes('boundary-user'), userKey.rawKey),
        password: await encryptV1(utf8ToBytes(markerPassword), userKey.rawKey),
        uris: [
          {
            uri: await encryptV1(utf8ToBytes('https://boundary.example.test/login'), userKey.rawKey),
            match: 0,
          },
        ],
      },
      // Extra fields that may exist on raw Vaultwarden cipher objects
      ...( {
        notes: await encryptV1(utf8ToBytes(markerNotes), userKey.rawKey),
        totp: await encryptV1(utf8ToBytes(markerTotp), userKey.rawKey),
      } as Record<string, unknown>),
    };

    const coreItems = await decryptVaultForCore([cipher], userKey, userKey.version);
    assert.equal(coreItems.length, 1);
    const serializedCoreItems = JSON.stringify(coreItems);
    assert.equal(serializedCoreItems.includes(markerPassword), false);
    assert.equal(serializedCoreItems.includes(markerNotes), false);
    assert.equal(serializedCoreItems.includes(markerTotp), false);

    const engine = await CoreEngine.create(
      fs.readFileSync(WASM_PATH),
      new Uint8Array(fs.readFileSync(PSL_BIN_PATH)),
    );
    try {
      assert.equal(
        engine.buildIndex(
          coreItems.map((it, idx) => ({
            numericId: idx,
            name: it.name,
            username: it.username,
            noSiteMatch: it.failed,
            uris: it.uris.map((u) => ({
              parsed: parseSavedUri(u.uri),
              matchType: normalizeMatchType(u.match),
            })),
          })),
        ),
        true,
      );

      const mem = engine.getMemoryBufferForTest();
      assert.ok(mem);
      const memBuf = Buffer.from(mem.buffer, mem.byteOffset, mem.byteLength);
      assert.equal(memBuf.includes(Buffer.from('boundary test login')), true);
      assert.equal(memBuf.includes(Buffer.from(markerPassword)), false);
      assert.equal(memBuf.includes(Buffer.from(markerNotes)), false);
      assert.equal(memBuf.includes(Buffer.from(markerTotp)), false);
      assert.equal(memBuf.includes(Buffer.from(userKey.rawKey)), false);
    } finally {
      engine.wipe();
    }
  });

  it('builds lazily, wipes on lock, blocks late build after lock, and degrades cleanly on load failure', async () => {
    if (!requireWasmIfCi()) return;
    const wasmBytes = fs.readFileSync(WASM_PATH);
    const pslBytes = new Uint8Array(fs.readFileSync(PSL_BIN_PATH));
    const userKey = { version: 1 as const, rawKey: new Uint8Array(crypto.randomBytes(64)) };

    const cipher: RawCipher = {
      id: 'item-bg-1',
      type: 1,
      name: await encryptV1(utf8ToBytes('Alpha Corp'), userKey.rawKey),
      login: {
        username: await encryptV1(utf8ToBytes('alpha-user'), userKey.rawKey),
        uris: [{ uri: await encryptV1(utf8ToBytes('https://alpha.example.test'), userKey.rawKey), match: 0 }],
      },
    };

    const ext = createFakeExt();
    await ext.storage.local.set({
      [LOCAL_ACCOUNT]: {
        serverUrl: 'https://vault.example.test',
        email: 'user@example.test',
        kdf: { kdf: 0, iterations: 600000 },
        wrappedUserKey: '2.fake|fake|fake',
        deviceId: 'dev-1',
        encryptedRefreshToken: null,
      },
      [LOCAL_SYNC_CACHE]: {
        syncedAt: 1000,
        ciphers: [cipher],
      },
    });
    await ext.storage.session.set({
      userKeyB64: bytesToBase64(userKey.rawKey),
      userKeyVersion: 1,
      lockAt: Date.now() + 60_000,
      stayDuration: '4h',
    });

    let loadCount = 0;
    let releaseGate: (() => void) | null = null;
    const controller = createBackgroundController(ext, fetch, {
      coreAssetLoader: async () => {
        loadCount++;
        if (releaseGate) {
          await new Promise<void>((resolve) => {
            const done = releaseGate!;
            releaseGate = () => {
              done();
              resolve();
            };
          });
        }
        return { wasmBytes, pslBytes };
      },
    });

    // 1. getState does NOT build the WASM index (lazy)
    const st = await controller.handleMessage({ type: 'getState' });
    assert.equal(st.ok, true);
    assert.equal(loadCount, 0);
    assert.equal(controller.coreIndex.hasActiveInstance(), false);

    // 2. First queryCore builds index and answers accurately
    const q = await controller.handleCoreQuery({
      type: 'queryCore',
      pageUrl: 'https://alpha.example.test/login',
      pageOnly: true,
    });
    assert.equal(q.coreAvailable, true);
    assert.equal(loadCount, 1);
    assert.equal(controller.coreIndex.hasActiveInstance(), true);
    assert.deepEqual(
      q.matches.map((m) => m.id),
      ['item-bg-1'],
    );

    // Capture memory view before lock
    const memView = controller.coreIndex.getEngineForTest()?.getMemoryBufferForTest();
    assert.ok(memView);
    assert.equal(
      Buffer.from(memView.buffer, memView.byteOffset, memView.byteLength).includes(
        Buffer.from('alpha corp'),
      ),
      true,
    );

    // 3. Lock wipes WASM memory immediately and drops instance
    const lockRes = await controller.handleMessage({ type: 'lock' });
    assert.equal(lockRes.ok, true);
    assert.equal(controller.coreIndex.hasActiveInstance(), false);
    assert.equal(
      Buffer.from(memView.buffer, memView.byteOffset, memView.byteLength).includes(
        Buffer.from('alpha corp'),
      ),
      false,
      'Marker must be wiped from WASM memory after lock',
    );

    // 4. Late build cannot resurrect index after lock
    await ext.storage.session.set({
      userKeyB64: bytesToBase64(userKey.rawKey),
      userKeyVersion: 1,
      lockAt: Date.now() + 60_000,
      stayDuration: '4h',
    });
    let gateResolved = false;
    releaseGate = () => {
      gateResolved = true;
    };
    const pendingQuery = controller.handleCoreQuery({
      type: 'queryCore',
      pageUrl: 'https://alpha.example.test/',
      pageOnly: true,
    });
    // Wait a tick for loadAssets to start, then lock while build is in-flight
    await new Promise((r) => setTimeout(r, 10));
    await controller.handleMessage({ type: 'lock' });
    // Now release the slow asset load
    releaseGate?.();
    const lateReply = await pendingQuery;
    assert.equal(gateResolved, true);
    assert.equal(lateReply.coreAvailable, false);
    assert.deepEqual(lateReply.matches, []);
    assert.equal(controller.coreIndex.hasActiveInstance(), false);

    // 5. Core load failure: vault still opens & plain list works, queryCore returns no matches
    const brokenController = createBackgroundController(ext, fetch, {
      coreAssetLoader: async () => {
        throw new Error('simulated wasm load error');
      },
    });
    await ext.storage.session.set({
      userKeyB64: bytesToBase64(userKey.rawKey),
      userKeyVersion: 1,
      lockAt: Date.now() + 60_000,
      stayDuration: '4h',
    });
    const stBroken = await brokenController.handleMessage({ type: 'getState' });
    assert.equal(stBroken.ok, true);
    if (stBroken.ok) {
      assert.equal(stBroken.state.screen, 'unlocked');
      assert.equal(stBroken.state.items.length, 1);
    }
    const qBroken = await brokenController.handleCoreQuery({
      type: 'queryCore',
      pageUrl: 'https://alpha.example.test/',
      pageOnly: true,
    });
    assert.equal(qBroken.coreAvailable, false);
    assert.deepEqual(qBroken.matches, []);
  });
});

describe('Speed benchmark (1,000 and 10,000 items)', () => {
  function generateItems(count: number): CoreItemInput[] {
    const domains = [
      'github.com',
      'gitlab.com',
      'example.co.uk',
      'a.github.io',
      'cloud.example.org',
      'mail.example.net',
      'bank.example.com',
      'docs.example.dev',
    ];
    const adj = ['Work', 'Personal', 'Staging', 'Prod', 'Admin', 'Dev', 'Billing', 'Backup'];
    const out: CoreItemInput[] = new Array(count);
    for (let i = 0; i < count; i++) {
      const dom = domains[i % domains.length]!;
      const sub = i % 5 === 0 ? `app${i % 13}.` : '';
      out[i] = {
        numericId: i,
        name: `${adj[i % adj.length]} ${dom.split('.')[0]} #${i}`,
        username: `user${i}@example.test`,
        noSiteMatch: false,
        uris: [{ parsed: parseSavedUri(`https://${sub}${dom}/login`), matchType: 0 }],
      };
    }
    return out;
  }

  for (const count of [1000, 10000]) {
    it(`benchmarks ${count} items within generous CI limits`, async () => {
      if (!requireWasmIfCi()) return;
      const items = generateItems(count);
      const engine = await CoreEngine.create(
        fs.readFileSync(WASM_PATH),
        new Uint8Array(fs.readFileSync(PSL_BIN_PATH)),
      );
      try {
        // Warmup
        assert.equal(engine.buildIndex(items), true);
        engine.query('https://app0.github.com/login', '', { pageOnly: true, limit: 50 });
        engine.query(null, 'work github', { limit: 50 });

        const buildIters = count === 1000 ? 10 : 3;
        const tb0 = performance.now();
        for (let i = 0; i < buildIters; i++) {
          assert.equal(engine.buildIndex(items), true);
        }
        const buildMs = (performance.now() - tb0) / buildIters;

        const qIters = count === 1000 ? 100 : 20;
        const ts0 = performance.now();
        for (let i = 0; i < qIters; i++) {
          const r = engine.query('https://app0.github.com/login', '', { pageOnly: true, limit: 50 });
          assert.ok(r && r.rows.length > 0);
        }
        const siteMs = (performance.now() - ts0) / qIters;

        const tq0 = performance.now();
        for (let i = 0; i < qIters; i++) {
          const r = engine.query(null, 'work github', { limit: 50 });
          assert.ok(r && r.rows.length > 0);
        }
        const searchMs = (performance.now() - tq0) / qIters;

        const tc0 = performance.now();
        for (let i = 0; i < qIters; i++) {
          const r = engine.query('https://app0.github.com/login', 'work', {
            pageFirst: true,
            limit: 50,
          });
          assert.ok(r && r.rows.length > 0);
        }
        const combinedMs = (performance.now() - tc0) / qIters;

        console.log(
          `  [bench ${count} items] build=${buildMs.toFixed(2)}ms site=${siteMs.toFixed(3)}ms search=${searchMs.toFixed(3)}ms combined=${combinedMs.toFixed(3)}ms`,
        );

        // Generous limits so CI never flakes on shared runners
        const maxBuildMs = count === 1000 ? 250 : 2500;
        const maxQueryMs = count === 1000 ? 50 : 250;
        assert.ok(buildMs < maxBuildMs, `Build ${count} items too slow: ${buildMs.toFixed(2)}ms`);
        assert.ok(siteMs < maxQueryMs, `Site query ${count} items too slow: ${siteMs.toFixed(3)}ms`);
        assert.ok(searchMs < maxQueryMs, `Search query ${count} items too slow: ${searchMs.toFixed(3)}ms`);
        assert.ok(combinedMs < maxQueryMs, `Combined query ${count} items too slow: ${combinedMs.toFixed(3)}ms`);
      } finally {
        engine.wipe();
      }
    });
  }
});
