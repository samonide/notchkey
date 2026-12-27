// Node-side QA harness using the real freshly built Blood WASM core and target src/ controller.
// Covers:
//   - Item 10: Build reproducibility (build A vs build B vs packed Chrome & Firefox), ABI/imports/exports/size/memory, official PSL vectors
//   - Item 8: WASM linear memory scan proving passwords, notes, TOTP, fields, uriChecksum & keys NEVER enter linear memory
//   - Item 4: WASM linear memory wipe proof (idle AND mid-cold-build on 10,000 items) for lock, auto-lock, sign-out, account switch, Reset
//   - Item 2: 125,000 random (page, savedUri) pairs verified against independent rules AND external tldts library (if installed)
import * as esbuild from 'esbuild';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import { domainToASCII } from 'node:url';
import {
  buildAttackTable,
  generateRandomCorpus,
  independentRegistrableDomain,
  loadIndependentPsl,
  refMatchSingle,
  SEED,
} from './independent-rules.mjs';

const args = process.argv.slice(2);
const getArg = (name, def) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : def;
};

const TARGET_ROOT = path.resolve(getArg('--target', process.cwd()));
const OUT_JSON = getArg('--out', null);
const TLDTS_PATH = getArg('--tldts', null);
const ONLY_LOCK_RACE = args.includes('--only-lock-race');

function assert(cond, msg) {
  if (!cond) throw new Error(`Assertion failed: ${msg}`);
}

const results = { checks: [], meta: {} };
function record(id, status, detail) {
  results.checks.push({ id, status, detail });
  console.log(`[${status.toUpperCase()}] ${id}: ${detail}`);
}

// --- Load optional independent tldts library ---
let tldts = null;
if (TLDTS_PATH && fs.existsSync(TLDTS_PATH)) {
  const req = createRequire(import.meta.url);
  tldts = req(TLDTS_PATH);
  console.log(`[info] Loaded independent PSL library tldts from ${TLDTS_PATH}`);
}

// --- Bundle target controller + core + crypto ---
const bundlePath = path.join(TARGET_ROOT, 'out', `qa-node-${process.pid}.mjs`);
fs.mkdirSync(path.dirname(bundlePath), { recursive: true });
await esbuild.build({
  stdin: {
    contents: `
      export * from './src/core/engine.ts';
      export * from './src/core/url-parts.ts';
      export * from './src/core/wire.ts';
      export * from './src/crypto/bytes.ts';
      export * from './src/crypto/enc-v1.ts';
      export * from './src/crypto/cose.ts';
      export * from './src/crypto/kdf.ts';
      export * from './src/crypto/vault.ts';
      export * from './src/background/controller.ts';
      export * from './src/background/core-index.ts';
    `,
    resolveDir: TARGET_ROOT,
    loader: 'ts',
  },
  bundle: true,
  format: 'esm',
  platform: 'node',
  target: 'node20',
  packages: 'external',
  outfile: bundlePath,
});
const app = await import(bundlePath);

// --- Helper: in-memory WebExt fake with separate local/session storage & alarms ---
function makeFakeExt() {
  const localData = new Map();
  const sessionData = new Map();
  const alarms = new Map();
  const makeStore = (map) => ({
    async get(keys) {
      if (keys == null) return Object.fromEntries(map.entries());
      if (typeof keys === 'string') return map.has(keys) ? { [keys]: map.get(keys) } : {};
      if (Array.isArray(keys)) {
        const out = {};
        for (const k of keys) if (map.has(k)) out[k] = map.get(k);
        return out;
      }
      const out = { ...keys };
      for (const k of Object.keys(keys)) if (map.has(k)) out[k] = map.get(k);
      return out;
    },
    async set(obj) {
      for (const [k, v] of Object.entries(obj)) map.set(k, structuredClone(v));
    },
    async remove(keys) {
      for (const k of Array.isArray(keys) ? keys : [keys]) map.delete(k);
    },
    async clear() { map.clear(); },
  });
  return {
    localData,
    sessionData,
    alarms,
    ext: {
      runtime: { id: 'qa-ext-id', getURL: (p) => `chrome-extension://qa-ext-id/${p}`, sendMessage: async () => {} },
      storage: { local: makeStore(localData), session: makeStore(sessionData) },
      alarms: {
        async create(name, info) { alarms.set(name, info); },
        async clear(name) { alarms.delete(name); },
        async get(name) { return alarms.get(name); },
        onAlarm: { addListener() {} },
      },
      permissions: { async contains() { return true; }, async request() { return true; } },
    },
  };
}

// --- Scan raw WASM linear memory for ASCII/UTF-8 and UTF-16LE encodings of marker ---
function countMarkerOccurrences(buf, marker) {
  const u8 = Buffer.from(buf.buffer, buf.byteOffset, buf.byteLength);
  let hits = 0;
  for (const enc of ['utf8', 'utf16le']) {
    const needle = Buffer.from(marker, enc);
    if (needle.length === 0) continue;
    let idx = 0;
    while ((idx = u8.indexOf(needle, idx)) !== -1) {
      hits++;
      idx += 1;
    }
  }
  return hits;
}

// --- Load built WASM & PSL ---
const wasmPath = path.join(TARGET_ROOT, 'dist', 'chrome', 'notchkey_core.wasm');
const wasmFfPath = path.join(TARGET_ROOT, 'dist', 'firefox', 'notchkey_core.wasm');
const pslBinPath = path.join(TARGET_ROOT, 'dist', 'chrome', 'psl.bin');
const pslDatPath = path.join(TARGET_ROOT, 'core', 'psl', 'public_suffix_list.dat');
const pslTestPath = path.join(TARGET_ROOT, 'tests', 'fixtures', 'test_psl.txt');
const toolchain = JSON.parse(fs.readFileSync(path.join(TARGET_ROOT, 'core', 'toolchain.json'), 'utf8'));

const wasmBuf = fs.readFileSync(wasmPath);
const wasmFfBuf = fs.readFileSync(wasmFfPath);
const pslBuf = fs.readFileSync(pslBinPath);
const psl = loadIndependentPsl(pslDatPath);

// 10. Check packed ABI, imports, exports, size, memory max, and Chrome == Firefox == fresh builds
if (!ONLY_LOCK_RACE) {
try {
  const mod = new WebAssembly.Module(wasmBuf);
  const imports = WebAssembly.Module.imports(mod);
  const exports = WebAssembly.Module.exports(mod).map((e) => e.name).sort();
  const expectedExports = [...toolchain.wasm.exports].sort();
  const chromeSha = crypto.createHash('sha256').update(wasmBuf).digest('hex');
  const ffSha = crypto.createHash('sha256').update(wasmFfBuf).digest('hex');
  const pslSha = crypto.createHash('sha256').update(pslBuf).digest('hex');

  assert(imports.length === 0, `expected 0 imports, got ${imports.length}`);
  assert(JSON.stringify(exports) === JSON.stringify(expectedExports), `exports mismatch: ${exports.join(',')}`);
  assert(wasmBuf.length <= toolchain.wasm.maxBytes, `wasm size ${wasmBuf.length} > ${toolchain.wasm.maxBytes}`);
  assert(chromeSha === ffSha, `chrome (${chromeSha}) != firefox (${ffSha})`);

  results.meta.wasmBytes = wasmBuf.length;
  results.meta.wasmMaxBytes = toolchain.wasm.maxBytes;
  results.meta.wasmSha256 = chromeSha;
  results.meta.pslBytes = pslBuf.length;
  results.meta.pslSha256 = pslSha;
  results.meta.exports = exports;

  // Verify build-a / build-b passed from workflow env if provided
  const buildASha = process.env.QA_BUILD_A_SHA || '';
  const buildBSha = process.env.QA_BUILD_B_SHA || '';
  if (buildASha && buildBSha) {
    assert(buildASha === buildBSha, `build A (${buildASha}) != build B (${buildBSha})`);
    assert(buildASha === chromeSha, `fresh build (${buildASha}) != packed chrome (${chromeSha})`);
    record('10.repro_build_compare', 'pass', `buildA == buildB == chrome == firefox (${wasmBuf.length} bytes, sha256 ${chromeSha}, 0 imports, ${exports.length} exports)`);
  } else {
    record('10.repro_build_compare', 'partial', `chrome == firefox (${wasmBuf.length} bytes, sha256 ${chromeSha}); buildA/buildB env not passed`);
  }
} catch (err) {
  record('10.repro_build_compare', 'fail', String(err.message || err));
}

// 10b. Verify official PSL test vectors against Blood WASM
try {
  const engine = await app.CoreEngine.create(wasmBuf, pslBuf);
  const lines = fs.readFileSync(pslTestPath, 'utf8').split(/\r?\n/);
  let tested = 0;
  for (const raw of lines) {
    const line = raw.trim();
    if (!line || line.startsWith('//')) continue;
    const m = /^checkPublicSuffix\(([^,]+),\s*([^)]+)\);$/.exec(line);
    if (!m) continue;
    const input = m[1].trim() === 'null' ? null : JSON.parse(m[1].trim().replace(/'/g, '"'));
    const expected = m[2].trim() === 'null' ? null : JSON.parse(m[2].trim().replace(/'/g, '"'));
    if (input === null) continue;
    const parts = app.parseSavedUri(input);
    const actual = parts ? engine.registrableDomain(parts.host) : null;
    const expectedAscii = expected === null ? null : domainToASCII(expected).toLowerCase();
    assert(actual === expectedAscii, `PSL vector ${input}: expected ${expected} (${expectedAscii}), got ${actual}`);
    tested++;
  }
  engine.wipe();
  record('10b.psl_official_vectors', 'pass', `${tested} official test_psl.txt vectors matched`);
} catch (err) {
  record('10b.psl_official_vectors', 'fail', String(err.message || err));
}

// 2. Node-side cross-check: 125,000 random pairs against independent rules + tldts
try {
  const engine = await app.CoreEngine.create(wasmBuf, pslBuf);
  const corpus = generateRandomCorpus(SEED, 500, 250);
  const coreInputs = corpus.savedItems.map((it, i) => ({
    numericId: i,
    name: `Item ${i}`,
    username: `u${i}@example.test`,
    noSiteMatch: false,
    uris: [{ parsed: app.parseSavedUri(it.uri), matchType: app.normalizeMatchType(it.match) }],
  }));
  assert(engine.buildIndex(coreInputs), 'buildIndex failed for 500 random items');

  let pairs = 0;
  let mismatches = 0;
  let firstMismatch = null;
  let tldtsDeltas = 0;
  const tldtsDeltaSamples = [];

  for (const pageUrl of corpus.pages) {
    const q = engine.query(pageUrl, '', { pageOnly: true, limit: 1000 });
    assert(q !== null, `query returned null for ${pageUrl}`);
    const byId = new Map(q.rows.map((r) => [r.numericId, r]));
    for (let i = 0; i < corpus.savedItems.length; i++) {
      pairs++;
      const it = corpus.savedItems[i];
      const exp = refMatchSingle(pageUrl, it.uri, it.match, psl);
      const got = byId.get(i);
      const gotStr = got ? got.siteStrength : 0;
      const gotDown = got ? got.httpDowngrade : false;
      if (gotStr !== exp.strength || gotDown !== exp.httpDowngrade) {
        mismatches++;
        if (!firstMismatch) {
          firstMismatch = { pageUrl, saved: it.uri, match: it.match, exp, got: { gotStr, gotDown } };
        }
      }
      // Cross-check PSL registrable domain against external tldts library (only once per page)
      if (tldts && i === 0) {
        const pp = app.parsePageUrl(pageUrl);
        if (pp && !pp.host.startsWith('[')) {
          const clean = pp.host.endsWith('.') ? pp.host.slice(0, -1) : pp.host;
          const wasmRd = engine.registrableDomain(pp.host);
          const indRd = independentRegistrableDomain(pp.host, psl);
          assert(wasmRd === indRd, `PSL mismatch wasm=${wasmRd} ind=${indRd} host=${pp.host}`);
          const tldRes = tldts.parse(clean, { allowPrivateDomains: true, allowIcannDomains: true });
          const tldRd = tldRes.isIp || !tldRes.domain || tldRes.hostname === tldRes.publicSuffix ? null : tldRes.domain;
          if (tldRd !== wasmRd) {
            tldtsDeltas++;
            if (tldtsDeltaSamples.length < 5) {
              tldtsDeltaSamples.push({ host: clean, wasmRd, tldRd });
            }
          }
        }
      }
    }
  }
  engine.wipe();
  assert(mismatches === 0, `${mismatches}/${pairs} mismatches; first=${JSON.stringify(firstMismatch)}`);
  const tldNote = tldts
    ? `tldts dataset deltas=${tldtsDeltas}${tldtsDeltaSamples.length ? ` samples=${JSON.stringify(tldtsDeltaSamples)}` : ''}`
    : 'tldts not provided';
  record('2.node_random_125k', 'pass', `seed=0x${SEED.toString(16)} pairs=${pairs} mismatches=0 (${tldNote})`);
} catch (err) {
  record('2.node_random_125k', 'fail', String(err.message || err));
}

// 8. WASM linear memory zero-leak proof for secrets (V1 + V2)
try {
  const userKey = new Uint8Array(64).fill(0x61);
  const enc = (s) => app.encryptV1(app.utf8ToBytes(s), userKey);
  const sha256B64 = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('base64');

  const markers = {
    pw: 'NK_MEM_SECRET_PW_884422',
    notes: 'NK_MEM_SECRET_NOTES_773311',
    totp: 'NK_MEM_SECRET_TOTP_662200',
    fieldName: 'NK_MEM_SECRET_FNAME_551199',
    fieldVal: 'NK_MEM_SECRET_FVAL_440088',
    csum: 'NK_MEM_SECRET_CSUM_339977',
  };
  const benign = {
    name: 'NK_MEM_BENIGN_NAME_1234',
    user: 'nk_mem_benign_user_5678',
    host: 'benign-mem-check.example',
  };
  const rawCiphers = [
    {
      id: 'sec-1',
      type: 1,
      name: await enc(benign.name),
      notes: await enc(markers.notes),
      fields: [{ name: await enc(markers.fieldName), value: await enc(markers.fieldVal), type: 1 }],
      login: {
        username: await enc(benign.user),
        password: await enc(markers.pw),
        totp: await enc(markers.totp),
        uris: [
          { uri: await enc(`https://${benign.host}/login`), match: 0, uriChecksum: await enc(sha256B64(`https://${benign.host}/login`)) },
          { uri: await enc('https://bad-csum-mem.example/'), match: 0, uriChecksum: await enc(markers.csum) },
        ],
      },
      deletedDate: null,
    },
  ];
  const fake = makeFakeExt();
  const ctrl = app.createBackgroundController(fake.ext, fetch, {
    coreAssetLoader: async () => ({ wasmBytes: wasmBuf.buffer.slice(wasmBuf.byteOffset, wasmBuf.byteOffset + wasmBuf.byteLength), pslBytes: pslBuf }),
  });
  const fakeUserKeyB64 = app.bytesToBase64(userKey);
  fake.localData.set('account', { serverUrl: 'https://vw.example', email: 'm@example.test', deviceId: 'dev-1', kdf: { kdf: 0, iterations: 600000 }, wrappedUserKey: 'stub', version: 1 });
  fake.localData.set('syncCache', { syncedAt: Date.now(), ciphers: rawCiphers });
  fake.localData.set('syncStamp', `${Date.now()}:1`);
  fake.sessionData.set('userKeyB64', fakeUserKeyB64);
  fake.sessionData.set('userKeyVersion', 1);
  fake.sessionData.set('lockAt', Date.now() + 3600_000);
  fake.sessionData.set('stayDuration', '4h');

  const qRes = await ctrl.handleCoreQuery({ type: 'queryCore', pageUrl: `https://${benign.host}/`, query: benign.name });
  assert(qRes.coreAvailable === true && qRes.matches.length === 1, `expected 1 match, got ${JSON.stringify(qRes)}`);
  const eng = ctrl.coreIndex.getEngineForTest();
  assert(eng !== null, 'engine should be active');
  const mem = eng.getMemoryBufferForTest();
  assert(mem && mem.length > 0, 'memory buffer unavailable');

  // Benign markers MUST be found in linear memory (proves our scan works)
  const benignNameLower = benign.name.toLowerCase();
  assert(countMarkerOccurrences(mem, benignNameLower) >= 1, 'benign name marker missing from WASM memory (scan bug?)');
  assert(countMarkerOccurrences(mem, benign.host) >= 1, 'benign host marker missing from WASM memory');

  // Secret markers MUST have 0 hits in linear memory (ASCII, UTF-8, UTF-16LE) and in response
  const respStr = JSON.stringify(qRes);
  for (const [k, m] of Object.entries(markers)) {
    assert(countMarkerOccurrences(mem, m) === 0, `secret marker ${k} leaked into WASM linear memory!`);
    assert(countMarkerOccurrences(mem, m.toLowerCase()) === 0, `lowercased secret marker ${k} leaked into WASM memory!`);
    assert(!respStr.includes(m), `secret marker ${k} leaked into queryCore response!`);
  }
  ctrl.coreIndex.wipeAndInvalidate();
  record('8.node_wasm_secret_memory_scan', 'pass', `0 hits for all 6 secret markers (pw/notes/totp/fieldName/fieldVal/checksum) in ${mem.length}-byte linear memory; benign markers confirmed present`);
} catch (err) {
  record('8.node_wasm_secret_memory_scan', 'fail', String(err.message || err));
}

// 4. Real WASM linear memory wipe proof: lock, auto-lock, signOut, accountSwitch, Reset
//    both IDLE and MID-COLD-BUILD on 10,000 items!
async function build10kCiphers(userKey) {
  const enc = (s) => app.encryptV1(app.utf8ToBytes(s), userKey);
  const ciphers = new Array(10000);
  const nameMarker = 'NK_WIPE_10K_NAME_UNIQUE';
  const userMarker = 'nk_wipe_10k_user_unique@example.test';
  const hostMarker = 'wipe-10k-unique.example';
  for (let start = 0; start < 10000; start += 500) {
    const end = Math.min(start + 500, 10000);
    await Promise.all(
      Array.from({ length: end - start }, async (_, off) => {
        const i = start + off;
        const isMark = i === 5000;
        ciphers[i] = {
          id: `w10k-${i}`,
          type: 1,
          name: await enc(isMark ? nameMarker : `Vault Item ${i}`),
          login: {
            username: await enc(isMark ? userMarker : `u${i}@example.test`),
            uris: [{ uri: await enc(isMark ? `https://${hostMarker}/` : `https://w${i}.example/`), match: 0 }],
          },
          deletedDate: null,
        };
      }),
    );
  }
  return { ciphers, markers: [nameMarker.toLowerCase(), userMarker.toLowerCase(), hostMarker] };
}

const wipeActions = ['lock', 'autoLock', 'signOut', 'accountSwitch', 'resetLocal'];
const sharedKey = new Uint8Array(64).fill(0x62);
const tenK = await build10kCiphers(sharedKey);

for (const phase of ['idle', 'midColdBuild']) {
  for (const action of wipeActions) {
    const label = `4.wipe_${phase}_${action}`;
    try {
      const fake = makeFakeExt();
      let releaseBuild = null;
      let buildStartedResolve = null;
      const buildStarted = new Promise((r) => { buildStartedResolve = r; });

      const assetLoader = async () => {
        if (phase === 'midColdBuild') {
          buildStartedResolve();
          await new Promise((r) => { releaseBuild = r; });
        }
        return { wasmBytes: wasmBuf.buffer.slice(wasmBuf.byteOffset, wasmBuf.byteOffset + wasmBuf.byteLength), pslBytes: pslBuf };
      };

      const ctrl = app.createBackgroundController(fake.ext, fetch, { coreAssetLoader: assetLoader });
      fake.localData.set('account', { serverUrl: 'https://vw.example', email: 'wipe@example.test', deviceId: 'dev-w', kdf: { kdf: 0, iterations: 600000 }, wrappedUserKey: 'stub', version: 1 });
      fake.localData.set('syncCache', { syncedAt: Date.now(), ciphers: tenK.ciphers });
      fake.localData.set('syncStamp', `${Date.now()}:1`);
      fake.sessionData.set('userKeyB64', app.bytesToBase64(sharedKey));
      fake.sessionData.set('userKeyVersion', 1);
      fake.sessionData.set('lockAt', Date.now() + 3600_000);
      fake.sessionData.set('stayDuration', '4h');

      let capturedMem = null;
      let pendingQuery = null;

      if (phase === 'idle') {
        const warm = await ctrl.handleCoreQuery({ type: 'queryCore', pageUrl: 'https://wipe-10k-unique.example/', query: 'NK_WIPE_10K_NAME_UNIQUE' });
        assert(warm.coreAvailable === true && warm.matches.length === 1, `warm query failed: ${JSON.stringify(warm)}`);
        const eng = ctrl.coreIndex.getEngineForTest();
        capturedMem = eng.getMemoryBufferForTest();
        assert(capturedMem !== null, 'missing linear memory');
        for (const m of tenK.markers) {
          assert(countMarkerOccurrences(capturedMem, m) >= 1, `marker ${m} not found before wipe`);
        }
      } else {
        // Start cold build of 10,000 items and pause inside assetLoader
        pendingQuery = ctrl.handleCoreQuery({ type: 'queryCore', pageUrl: 'https://wipe-10k-unique.example/', query: 'NK_WIPE_10K_NAME_UNIQUE' });
        await Promise.race([buildStarted, new Promise((_, rej) => setTimeout(() => rej(new Error('buildStarted timeout')), 5000))]);
      }

      // Trigger the lifecycle action
      if (action === 'lock') {
        await ctrl.handleMessage({ type: 'lock' });
      } else if (action === 'autoLock') {
        fake.sessionData.set('lockAt', Date.now() - 10_000);
        await ctrl.handleAlarm('notchkey-autolock');
      } else if (action === 'signOut') {
        await ctrl.handleMessage({ type: 'signOut' });
      } else if (action === 'accountSwitch') {
        await ctrl.handleMessage({ type: 'signOut' });
        fake.localData.set('account', { serverUrl: 'https://vw2.example', email: 'other@example.test', deviceId: 'dev-w2', kdf: { kdf: 0, iterations: 600000 }, wrappedUserKey: 'stub2', version: 1 });
      } else if (action === 'resetLocal') {
        await ctrl.handleMessage({ type: 'resetLocal' });
      }

      if (phase === 'midColdBuild') {
        releaseBuild();
        const lateRes = await Promise.race([pendingQuery, new Promise((_, rej) => setTimeout(() => rej(new Error('lateQuery timeout')), 15000))]);
        assert(lateRes.coreAvailable === false && lateRes.matches.length === 0, `mid-cold-build late query returned matches: ${JSON.stringify(lateRes)}`);
      }

      // Verify instance dropped and markers wiped
      assert(ctrl.coreIndex.hasActiveInstance() === false, 'engine instance still active after action');
      if (capturedMem) {
        for (const m of tenK.markers) {
          const left = countMarkerOccurrences(capturedMem, m);
          assert(left === 0, `marker ${m} still present (${left}x) in WASM memory after ${action}!`);
        }
      }

      // Subsequent queryCore must return no matches
      const after = await ctrl.handleCoreQuery({ type: 'queryCore', pageUrl: 'https://wipe-10k-unique.example/', query: 'NK_WIPE_10K_NAME_UNIQUE' });
      assert(after.coreAvailable === false && after.matches.length === 0, `post-${action} queryCore leaked matches: ${JSON.stringify(after)}`);

      // No index keys in storage
      const allKeys = [...fake.localData.keys(), ...fake.sessionData.keys()];
      const badKeys = allKeys.filter((k) => /index|wasm|psl|nk_|core/i.test(k));
      assert(badKeys.length === 0, `unexpected index-like storage keys: ${badKeys.join(',')}`);

      record(label, 'pass', `${phase} ${action}: instance dropped, ${capturedMem ? '0 marker hits in wiped linear memory, ' : ''}post-query empty, 0 index keys in storage`);
    } catch (err) {
      record(label, 'fail', String(err.message || err));
    }
  }
}

// 1b. Quick attack table sanity check directly via WASM (browser test also runs full table)
try {
  const engine = await app.CoreEngine.create(wasmBuf, pslBuf);
  const atk = buildAttackTable();
  const inputs = atk.map((row, i) => ({
    numericId: i,
    name: `Atk ${i}`,
    username: `u${i}`,
    noSiteMatch: false,
    uris: [{ parsed: app.parseSavedUri(row.saved), matchType: app.normalizeMatchType(row.match) }],
  }));
  assert(engine.buildIndex(inputs), 'attack table buildIndex failed');
  let failures = 0;
  for (let i = 0; i < atk.length; i++) {
    const row = atk[i];
    const q = engine.query(row.page, '', { pageOnly: !row.expectRegex, limit: 200 });
    const hit = q.rows.find((r) => r.numericId === i);
    const gotStr = hit ? hit.siteStrength : 0;
    const gotDown = hit ? hit.httpDowngrade : false;
    const gotRegex = hit ? hit.unsupportedRegex : false;
    const expDown = row.expectDowngrade ?? false;
    const expRegex = row.expectRegex ?? false;
    const ok = gotStr === row.expectStrength && (!row.expectStrength || gotDown === expDown) && (!expRegex || gotRegex === true);
    if (!ok) {
      failures++;
      console.error(`  [ATK FAIL] ${row.name}: exp=(str=${row.expectStrength},down=${expDown},rx=${expRegex}) got=(str=${gotStr},down=${gotDown},rx=${gotRegex})`);
    }
  }
  engine.wipe();
  assert(failures === 0, `${failures}/${atk.length} attack cases failed`);
  record('1b.node_attack_table', 'pass', `${atk.length}/${atk.length} independent attack cases matched`);
} catch (err) {
  record('1b.node_attack_table', 'fail', String(err.message || err));
}
} // end !ONLY_LOCK_RACE

// ---------------------------------------------------------------------------
// Steered Lock-Race Suite (must FAIL on cc56799 and PASS on ea77f98)
// Holds session.clear, session.get (key read), and the WASM build open while
// starting queries in between.
// ---------------------------------------------------------------------------
function makeSteeredStore(map, hooks) {
  return {
    async get(keys) {
      if (hooks?.onGet) await hooks.onGet(keys);
      if (keys == null) return Object.fromEntries(map.entries());
      if (typeof keys === 'string') return map.has(keys) ? { [keys]: map.get(keys) } : {};
      if (Array.isArray(keys)) {
        const out = {};
        for (const k of keys) if (map.has(k)) out[k] = map.get(k);
        return out;
      }
      const out = { ...keys };
      for (const k of Object.keys(keys)) if (map.has(k)) out[k] = map.get(k);
      return out;
    },
    async set(obj) {
      if (hooks?.onSet) await hooks.onSet(obj);
      for (const [k, v] of Object.entries(obj)) map.set(k, structuredClone(v));
    },
    async remove(keys) {
      if (hooks?.onRemove) await hooks.onRemove(keys);
      for (const k of Array.isArray(keys) ? keys : [keys]) map.delete(k);
    },
    async clear() {
      if (hooks?.onClear) await hooks.onClear();
      map.clear();
    },
  };
}

function makeSteeredEnv(sessionHooks, localHooks) {
  const localData = new Map();
  const sessionData = new Map();
  const alarms = new Map();
  const ext = {
    runtime: { id: 'qa-ext-id', getURL: (p) => `chrome-extension://qa-ext-id/${p}`, sendMessage: async () => {} },
    storage: {
      local: makeSteeredStore(localData, localHooks),
      session: makeSteeredStore(sessionData, sessionHooks),
    },
    alarms: {
      async create(name, info) { alarms.set(name, info); },
      async clear(name) { alarms.delete(name); },
      async get(name) { return alarms.get(name); },
      onAlarm: { addListener() {} },
    },
    permissions: { async contains() { return true; }, async request() { return true; } },
  };
  return { localData, sessionData, alarms, ext };
}

async function seedSmallUnlocked(env, userKey, host = 'race-check.example') {
  const enc = (s) => app.encryptV1(app.utf8ToBytes(s), userKey);
  const cipher = {
    id: 'race-1',
    type: 1,
    name: await enc('Race Target'),
    login: {
      username: await enc('race@example.test'),
      uris: [{ uri: await enc(`https://${host}/login`), match: 0 }],
    },
    deletedDate: null,
  };
  env.localData.set('account', {
    serverUrl: 'https://vw.example',
    email: 'race@example.test',
    deviceId: 'dev-race',
    kdf: { kdf: 0, iterations: 600000 },
    wrappedUserKey: 'stub',
    version: 1,
  });
  env.localData.set('syncCache', { syncedAt: Date.now(), ciphers: [cipher] });
  env.localData.set('syncStamp', `${Date.now()}:1`);
  env.sessionData.set('userKeyB64', app.bytesToBase64(userKey));
  env.sessionData.set('userKeyVersion', 1);
  env.sessionData.set('lockAt', Date.now() + 3600_000);
  env.sessionData.set('stayDuration', '4h');
  return { host };
}

const raceKey = new Uint8Array(64).fill(0x64);
const raceAssetLoader = async () => ({
  wasmBytes: wasmBuf.buffer.slice(wasmBuf.byteOffset, wasmBuf.byteOffset + wasmBuf.byteLength),
  pslBytes: pslBuf,
});
const withTimeout = (p, ms, label) =>
  Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error(`timeout: ${label}`)), ms))]);

// S1/S2/S3: Hold session.clear() open during lock, signOut, and resetLocal; start queryCore in between
for (const action of ['lock', 'signOut', 'resetLocal']) {
  try {
    let clearEnteredResolve;
    const clearEntered = new Promise((r) => { clearEnteredResolve = r; });
    let releaseClear;
    const clearGate = new Promise((r) => { releaseClear = r; });
    let armClear = false;
    const env = makeSteeredEnv({
      async onClear() {
        if (!armClear) return;
        armClear = false;
        clearEnteredResolve();
        await clearGate;
      },
    });
    const { host } = await seedSmallUnlocked(env, raceKey);
    const ctrl = app.createBackgroundController(env.ext, fetch, { coreAssetLoader: raceAssetLoader });
    const warm = await ctrl.handleCoreQuery({ type: 'queryCore', pageUrl: `https://${host}/`, query: 'Race' });
    assert(warm.coreAvailable === true && warm.matches.length === 1, 'warm query failed');

    armClear = true;
    const actionP = ctrl.handleMessage({ type: action });
    await withTimeout(clearEntered, 5000, `${action} clearEntered`);

    // Fire queryCore WHILE session.clear() is held open (key is still in session storage!)
    const midRes = await withTimeout(
      ctrl.handleCoreQuery({ type: 'queryCore', pageUrl: `https://${host}/`, query: 'Race' }),
      5000,
      `${action} midQuery`,
    );
    releaseClear();
    await withTimeout(actionP, 5000, `${action} finish`);

    assert(
      midRes.coreAvailable === false && midRes.matches.length === 0,
      `LEAK while session.clear() held open during ${action}: ${JSON.stringify(midRes)}`,
    );
    record(`lock_race_steered_hold_clear_${action}`, 'pass', `queryCore refused while session.clear() held open (reason=${midRes.reason}, matches=0)`);
  } catch (err) {
    record(`lock_race_steered_hold_clear_${action}`, 'fail', String(err.message || err));
  }
}

// S4: session.clear/remove/set all fail -> key remains in session -> queryCore MUST stay refused
try {
  let failClear = false;
  const env = makeSteeredEnv({
    async onClear() { if (failClear) throw new Error('forced clear failure'); },
    async onRemove() { if (failClear) throw new Error('forced remove failure'); },
    async onSet() { if (failClear) throw new Error('forced set failure'); },
  });
  const { host } = await seedSmallUnlocked(env, raceKey);
  const ctrl = app.createBackgroundController(env.ext, fetch, { coreAssetLoader: raceAssetLoader });
  const warm = await ctrl.handleCoreQuery({ type: 'queryCore', pageUrl: `https://${host}/`, query: 'Race' });
  assert(warm.coreAvailable === true && warm.matches.length === 1, 'warm query failed');

  failClear = true;
  const lockRes = await ctrl.handleMessage({ type: 'lock' });
  assert(lockRes.ok === false, `expected lock failure when session cannot clear, got ${JSON.stringify(lockRes)}`);

  const afterFail = await ctrl.handleCoreQuery({ type: 'queryCore', pageUrl: `https://${host}/`, query: 'Race' });
  assert(
    afterFail.coreAvailable === false && afterFail.matches.length === 0,
    `LEAK after failed session clear: ${JSON.stringify(afterFail)}`,
  );
  record('lock_race_steered_clear_failed', 'pass', `sticky refusal held after failed clear (reason=${afterFail.reason}, matches=0)`);
} catch (err) {
  record('lock_race_steered_clear_failed', 'fail', String(err.message || err));
}

// S5: Hold key read (session.get) inside queryCore, run lock clearSessionRaw() past it, then release read
try {
  let getCount = 0;
  let queryReadEnteredResolve;
  const queryReadEntered = new Promise((r) => { queryReadEnteredResolve = r; });
  let releaseQueryRead;
  const queryReadGate = new Promise((r) => { releaseQueryRead = r; });
  let armed = false;

  const env = makeSteeredEnv({
    async onGet() {
      if (!armed) return;
      getCount++;
      // First get() while armed is queryCore's readSessionRaw() inside enqueueWrite.
      // Let lock's own readSessionRaw() (2nd call) and clearSessionRaw() proceed!
      if (getCount === 1) {
        queryReadEnteredResolve();
        await queryReadGate;
      }
    },
  });
  const { host } = await seedSmallUnlocked(env, raceKey);
  const ctrl = app.createBackgroundController(env.ext, fetch, { coreAssetLoader: raceAssetLoader });
  const warm = await ctrl.handleCoreQuery({ type: 'queryCore', pageUrl: `https://${host}/`, query: 'Race' });
  assert(warm.coreAvailable === true && warm.matches.length === 1, 'warm query failed');

  armed = true;
  const qP = ctrl.handleCoreQuery({ type: 'queryCore', pageUrl: `https://${host}/`, query: 'Race' });
  await withTimeout(queryReadEntered, 5000, 'queryReadEntered');

  // Fire lock now; its readSessionRaw() runs (getCount === 2) and clearSessionRaw() completes
  // while queryCore is still paused holding the pre-lock userKey!
  const lockP = ctrl.handleMessage({ type: 'lock' });
  // Give lock's clearSessionRaw() time to complete while queryCore's key read is paused
  for (let i = 0; i < 40 && env.sessionData.has('userKeyB64'); i++) {
    await new Promise((r) => setTimeout(r, 10));
  }
  assert(!env.sessionData.has('userKeyB64'), 'lock did not clear session key while queryCore read was paused');

  releaseQueryRead();
  const [qRes] = await withTimeout(Promise.all([qP, lockP]), 5000, 'hold_key_read finish');
  assert(
    qRes.coreAvailable === false && qRes.matches.length === 0,
    `LEAK when lock cleared session during held key read: ${JSON.stringify(qRes)}`,
  );
  record('lock_race_steered_hold_key_read', 'pass', `queryCore caught lock wipe after held session.get() (reason=${qRes.reason}, matches=0)`);
} catch (err) {
  record('lock_race_steered_hold_key_read', 'fail', String(err.message || err));
}

// S6: Hold WASM build (storage.local.get('syncCache')) open, fire lock + mid-build query, release build
try {
  let buildReadEnteredResolve;
  const buildReadEntered = new Promise((r) => { buildReadEnteredResolve = r; });
  let releaseBuildRead;
  const buildReadGate = new Promise((r) => { releaseBuildRead = r; });
  let armBuildHold = true;

  const env = makeSteeredEnv(undefined, {
    async onGet(keys) {
      if (!armBuildHold) return;
      const isSync = keys === 'syncCache' || (Array.isArray(keys) && keys.includes('syncCache'));
      if (isSync) {
        armBuildHold = false;
        buildReadEnteredResolve();
        await buildReadGate;
      }
    },
  });
  const { host } = await seedSmallUnlocked(env, raceKey);
  const ctrl = app.createBackgroundController(env.ext, fetch, { coreAssetLoader: raceAssetLoader });

  const qBuildP = ctrl.handleCoreQuery({ type: 'queryCore', pageUrl: `https://${host}/`, query: 'Race' });
  await withTimeout(buildReadEntered, 5000, 'buildReadEntered');

  const lockP = ctrl.handleMessage({ type: 'lock' });
  await withTimeout(lockP, 5000, 'lock during held build');
  const qAfterLock = await ctrl.handleCoreQuery({ type: 'queryCore', pageUrl: `https://${host}/`, query: 'Race' });

  releaseBuildRead();
  const qBuildRes = await withTimeout(qBuildP, 5000, 'qBuildRes');
  assert(qBuildRes.coreAvailable === false && qBuildRes.matches.length === 0, `held build returned matches after lock: ${JSON.stringify(qBuildRes)}`);
  assert(qAfterLock.coreAvailable === false && qAfterLock.matches.length === 0, `post-lock query returned matches: ${JSON.stringify(qAfterLock)}`);
  assert(ctrl.coreIndex.hasActiveInstance() === false, 'engine instance survived lock after held build');
  record('lock_race_steered_hold_build', 'pass', `held build and post-lock query both empty, instance dropped`);
} catch (err) {
  record('lock_race_steered_hold_build', 'fail', String(err.message || err));
}

if (OUT_JSON) {
  fs.mkdirSync(path.dirname(OUT_JSON), { recursive: true });
  fs.writeFileSync(OUT_JSON, JSON.stringify(results, null, 2));
}
fs.rmSync(bundlePath, { force: true });

const failed = results.checks.filter((c) => c.status === 'fail');
console.log(`\nNODE HARNESS SUMMARY: ${results.checks.length - failed.length}/${results.checks.length} passed, ${failed.length} failed`);
if (failed.length > 0) process.exit(1);
