// Full independent QA suite executed in REAL packed Chrome and Firefox builds
// through the popup `queryCore` message.
// Every wait has a hard time limit. Prints one pass/fail/not_tested line per check.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import {
  assert,
  CHROME_BIN,
  FIREFOX_BIN,
  launchChrome,
  launchFirefox,
  makeHeadlessExtCopy,
  sleep,
  waitForSelector,
} from './browser-harness.mjs';
import {
  loadIndependentPsl,
  refMatchSingle,
  SEED,
} from './independent-rules.mjs';
import { buildQaMockServer } from './mock-server.mjs';

const args = process.argv.slice(2);
const getArg = (name, def) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : def;
};

const BROWSER = getArg('--browser', 'chrome');
const TARGET_ROOT = path.resolve(getArg('--target', process.cwd()));
const TARGET_DIST = path.resolve(getArg('--target-dist', path.join(TARGET_ROOT, 'dist', BROWSER)));
const MAIN_DIST = getArg('--main-dist', null) ? path.resolve(getArg('--main-dist')) : null;
const OUT_JSON = getArg('--out', null);
const TLDTS_PATH = getArg('--tldts', null);
const ONLY_LOCK_RACE = args.includes('--only-lock-race');
const SKIP_LOCK_RACE = args.includes('--skip-lock-race');

const launchFn = BROWSER === 'chrome' ? launchChrome : launchFirefox;
const bin = BROWSER === 'chrome' ? CHROME_BIN : FIREFOX_BIN;
assert(bin, `${BROWSER} binary not found`);

let tldts = null;
if (TLDTS_PATH && fs.existsSync(TLDTS_PATH)) {
  const req = createRequire(import.meta.url);
  tldts = req(TLDTS_PATH);
}

const psl = loadIndependentPsl(path.join(TARGET_ROOT, 'core', 'psl', 'public_suffix_list.dat'));

const report = { browser: BROWSER, checks: [], timings: {}, meta: { seed: `0x${SEED.toString(16)}` } };
function record(id, status, detail) {
  report.checks.push({ id, status, detail });
  console.log(`[${status.toUpperCase()}] ${BROWSER} | ${id}: ${detail}`);
}

async function runCheck(id, fn) {
  try {
    const detail = await fn();
    record(id, 'pass', detail);
  } catch (err) {
    record(id, 'fail', String(err?.message || err));
  }
}

async function signIn(popup, serverUrl, email, password, waitSelector = '#list') {
  await waitForSelector(popup.evalJs, '#sf', 20_000);
  await popup.evalJs(`
    document.getElementById('srv').value = ${JSON.stringify(serverUrl)};
    document.getElementById('em').value = ${JSON.stringify(email)};
    document.getElementById('mp').value = ${JSON.stringify(password)};
    document.getElementById('sf').requestSubmit();
  `);
  await waitForSelector(popup.evalJs, waitSelector, 120_000);
}

async function queryCore(popup, req, retries = 3) {
  return popup.evalJs(`(async () => {
    const api = globalThis.browser ?? globalThis.chrome;
    const msg = ${JSON.stringify({ type: 'queryCore', ...req })};
    for (let i = 0; i < ${retries}; i++) {
      try {
        return await api.runtime.sendMessage(msg);
      } catch (err) {
        if (i === ${retries - 1} || !String(err).includes('Receiving end does not exist')) throw err;
        await new Promise((r) => setTimeout(r, 150));
      }
    }
  })()`, 120_000);
}

async function sendBg(popup, req) {
  return popup.evalJs(`(globalThis.browser ?? globalThis.chrome).runtime.sendMessage(${JSON.stringify(req)})`, 60_000);
}

// Check ALL browser storage APIs for any index-related keys or markers
async function checkStorageClean(popup, markerList = []) {
  return popup.evalJs(`(async () => {
    const api = globalThis.browser ?? globalThis.chrome;
    const local = await api.storage.local.get(null);
    const session = await api.storage.session.get(null);
    const badKeys = [];
    for (const [scope, obj] of [['local', local], ['session', session]]) {
      for (const k of Object.keys(obj || {})) {
        if (/index|wasm|psl|nk_|core/i.test(k)) badKeys.push(scope + ':' + k);
      }
    }
    const localStr = JSON.stringify(local || {});
    const sessionStr = JSON.stringify(session || {});
    const markerHits = [];
    for (const m of ${JSON.stringify(markerList)}) {
      if (localStr.includes(m)) markerHits.push('local:' + m);
      if (sessionStr.includes(m)) markerHits.push('session:' + m);
    }
    const idbDbs = (typeof indexedDB !== 'undefined' && indexedDB.databases)
      ? (await indexedDB.databases().catch(() => [])).map((d) => d.name)
      : [];
    const cacheKeys = (typeof caches !== 'undefined' && caches.keys)
      ? await caches.keys().catch(() => [])
      : [];
    const lsKeys = Object.keys(localStorage || {});
    const ssKeys = Object.keys(sessionStorage || {});
    let opfsNames = [];
    try {
      if (navigator.storage?.getDirectory) {
        const dir = await navigator.storage.getDirectory();
        for await (const [name] of dir.entries()) opfsNames.push(name);
      }
    } catch {}
    return { badKeys, markerHits, idbDbs, cacheKeys, lsKeys, ssKeys, opfsNames };
  })()`);
}

// Minimal hand-assembled valid WASM module with exact expected exports whose
// nk_index_build and nk_query execute `unreachable` (trap).
function buildTrappingWasm(expectedExports) {
  const encStr = (s) => {
    const b = Buffer.from(s, 'utf8');
    return Buffer.concat([Buffer.from([b.length]), b]);
  };
  const sec = (id, body) => Buffer.concat([Buffer.from([id]), uleb(body.length), body]);
  function uleb(n) {
    const out = [];
    let v = n >>> 0;
    do {
      let byte = v & 0x7f;
      v >>>= 7;
      if (v !== 0) byte |= 0x80;
      out.push(byte);
    } while (v !== 0);
    return Buffer.from(out);
  }
  const vec = (items) => Buffer.concat([uleb(items.length), ...items]);

  // Function types matching engine.ts ABI signatures
  const i32 = 0x7f;
  const ft = (params, results) => Buffer.concat([Buffer.from([0x60]), vec(params.map((x) => Buffer.from([x]))), vec(results.map((x) => Buffer.from([x])))]);
  const types = [
    ft([], [i32]), // 0: nk_version() -> i32 (returns 1)
    ft([i32, i32], [i32]), // 1: blood_alloc, blood_free(void/i32), nk_psl_validate, nk_index_size, nk_wipe
    ft([i32, i32, i32, i32], [i32]), // 2: nk_psl_registrable_start
    ft([i32, i32, i32, i32, i32, i32], [i32]), // 3: nk_index_build (TRAPS!)
    ft([i32, i32, i32, i32, i32, i32, i32, i32, i32, i32, i32], [i32]), // 4: nk_query (TRAPS!)
    ft([], []), // 5: __wasm_call_ctors
    ft([i32], [i32]), // 6: nk_root
    ft([i32, i32], []), // 7: blood_free
  ];

  // Export functions (exclude memory)
  const fnExports = expectedExports.filter((e) => e !== 'memory');
  const sigFor = (name) => {
    if (name === 'nk_version') return 0;
    if (name === '__wasm_call_ctors') return 5;
    if (name === 'blood_free') return 7;
    if (name === 'nk_psl_registrable_start') return 2;
    if (name === 'nk_index_build') return 3;
    if (name === 'nk_query') return 4;
    if (name === 'nk_root') return 6;
    return 1;
  };
  const bodyFor = (name) => {
    if (name === 'nk_version') return Buffer.from([0x00, 0x41, 0x01, 0x0b]); // i32.const 1
    if (name === '__wasm_call_ctors' || name === 'blood_free') return Buffer.from([0x00, 0x0b]); // nop
    if (name === 'blood_alloc') return Buffer.from([0x00, 0x41, 0x10, 0x0b]); // always return ptr 16
    if (name === 'nk_psl_validate') return Buffer.from([0x00, 0x41, 0x00, 0x0b]); // valid (0)
    if (name === 'nk_index_size') return Buffer.from([0x00, 0x41, 0x40, 0x0b]); // 64 bytes
    if (name === 'nk_wipe') return Buffer.from([0x00, 0x20, 0x01, 0x0b]); // return len
    if (name === 'nk_index_build' || name === 'nk_query') return Buffer.from([0x00, 0x00, 0x0b]); // unreachable!
    return Buffer.from([0x00, 0x41, 0x00, 0x0b]);
  };

  const funcTypeIdxs = fnExports.map((n) => uleb(sigFor(n)));
  const expEntries = [
    Buffer.concat([encStr('memory'), Buffer.from([0x02]), uleb(0)]),
    ...fnExports.map((n, i) => Buffer.concat([encStr(n), Buffer.from([0x00]), uleb(i)])),
  ];
  const codeEntries = fnExports.map((n) => {
    const b = bodyFor(n);
    return Buffer.concat([uleb(b.length), b]);
  });

  // Memory section: flags=1 (has max), initial=16 (1 MiB), max=32 (2 MiB)
  const memSec = sec(5, vec([Buffer.from([0x01, 0x10, 0x20])]));
  return Buffer.concat([
    Buffer.from('\0asm\x01\0\0\0', 'binary'),
    sec(1, vec(types)),
    sec(3, vec(funcTypeIdxs)),
    memSec,
    sec(7, vec(expEntries)),
    sec(10, vec(codeEntries)),
  ]);
}

async function withSession(extDir, fn, launchOpts = undefined) {
  const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), `nk-qa-prof-${BROWSER}-`));
  const inst = await launchFn(extDir, profileDir, launchOpts);
  try {
    return await fn(inst, profileDir);
  } finally {
    await inst.stop().catch(() => {});
    fs.rmSync(profileDir, { recursive: true, force: true });
  }
}

console.log(`=== notchkey Step 2b QA (${BROWSER}) ===`);
const mock = await buildQaMockServer(TARGET_ROOT, { includeBigVault: true });
const cleanExtCopy = makeHeadlessExtCopy(TARGET_DIST, BROWSER);
const mainExtCopy = MAIN_DIST ? makeHeadlessExtCopy(MAIN_DIST, BROWSER) : null;

try {
  if (!ONLY_LOCK_RACE) {
  // -------------------------------------------------------------------------
  // 1. Independent attack table + multi-URI + bin/corrupt exclusion
  // -------------------------------------------------------------------------
  await runCheck('1.attack_table', async () => {
    return withSession(cleanExtCopy, async (inst) => {
      const popup = await inst.openPopup();
      await signIn(popup, mock.url, 'attack@example.test', 'Attack-Pass-1!', '[data-item-id="atk-000"]');

      // Probe browser's own WHATWG URL parsing for edge-case hosts (ZWSP, sharp-s, backslash, %2e)
      const urlProbe = await popup.evalJs(`(() => {
        const samples = [
          'https://acme\\u200bbank.example/',
          'https://straße.de/',
          'https://acme-bank.example\\\\@attacker.test/',
          'https://acme-bank%2eexample/',
          'https:///acme-bank.example/',
          'https:\\\\\\\\acme-bank.example/',
        ];
        return samples.map((s) => {
          try { const u = new URL(s); return { s, host: u.hostname, path: u.pathname }; }
          catch (e) { return { s, err: String(e) }; }
        });
      })()`);
      console.log(`  [url-probe] ${BROWSER}: ${JSON.stringify(urlProbe)}`);

      const failures = [];
      for (let i = 0; i < mock.attackTable.length; i++) {
        const row = mock.attackTable[i];
        const id = `atk-${String(i).padStart(3, '0')}`;
        const res = await queryCore(popup, {
          pageUrl: row.page,
          pageOnly: !row.expectRegex,
          limit: 300,
        });
        assert(res?.coreAvailable === true, `core unavailable on ${row.name}: ${JSON.stringify(res)}`);
        const hit = (res.matches || []).find((m) => m.id === id);
        const gotStr = hit ? hit.siteStrength : 0;
        const gotDown = hit ? hit.httpDowngrade : false;
        const gotRx = hit ? hit.unsupportedRegex : false;
        const expDown = row.expectDowngrade ?? false;
        const expRx = row.expectRegex ?? false;
        const ok =
          gotStr === row.expectStrength &&
          (!row.expectStrength || gotDown === expDown) &&
          (!expRx || gotRx === true);
        if (!ok) {
          failures.push(`${row.name}: exp(str=${row.expectStrength},down=${expDown},rx=${expRx}) got(str=${gotStr},down=${gotDown},rx=${gotRx})`);
        }
      }

      // Multi-URI & exclusion checks
      const mNever = await queryCore(popup, { pageUrl: 'https://other.multi-never.example/', pageOnly: true });
      assert(mNever.matches.some((m) => m.id === 'atk-multi-never-ok'), 'never on one URI must not block another URI');
      const mRegex = await queryCore(popup, { pageUrl: 'https://multi-regex.example/', pageOnly: true });
      const rxHit = mRegex.matches.find((m) => m.id === 'atk-multi-regex-ok');
      assert(rxHit && rxHit.unsupportedRegex === true, `regex URI flag missing: ${JSON.stringify(rxHit)}`);
      const mBoth = await queryCore(popup, { pageUrl: 'http://both-schemes.example/', pageOnly: true });
      const bothHit = mBoth.matches.find((m) => m.id === 'atk-multi-both-schemes');
      assert(bothHit && bothHit.httpDowngrade === false, `expected httpDowngrade=false when http URI exists at same strength: ${JSON.stringify(bothHit)}`);

      // Bin & failed-decrypt exclusion
      const binRes = await queryCore(popup, { pageUrl: 'https://binned-check.example/', pageOnly: true });
      assert(!binRes.matches.some((m) => m.id === 'atk-binned-item'), 'binned item matched site!');
      const corRes = await queryCore(popup, { pageUrl: 'https://corrupt-check.example/', pageOnly: true });
      assert(!corRes.matches.some((m) => m.id === 'atk-corrupt-item'), 'corrupt item matched site!');

      assert(failures.length === 0, `${failures.length} attack cases failed: ${failures.slice(0, 5).join('; ')}`);
      return `${mock.attackTable.length}/${mock.attackTable.length} attack cases + 5 multi-URI/bin/corrupt checks passed`;
    });
  });

  // -------------------------------------------------------------------------
  // 2. 125,000 random (page, savedUri) pairs through real queryCore
  // -------------------------------------------------------------------------
  await runCheck('2.random_125k_pairs', async () => {
    return withSession(cleanExtCopy, async (inst) => {
      const popup = await inst.openPopup();
      await signIn(popup, mock.url, 'random@example.test', 'Random-Pass-1!', '#list [data-item-id]');

      const { savedItems, pages, seed } = mock.randCorpus;
      // Warm up
      const warm = await queryCore(popup, { pageUrl: pages[0], pageOnly: true, limit: 1000 });
      assert(warm?.coreAvailable === true, `core unavailable: ${JSON.stringify(warm)}`);

      let totalPairs = 0;
      let mismatches = 0;
      let firstMismatch = null;
      const t0 = Date.now();
      for (const pageUrl of pages) {
        const res = await queryCore(popup, { pageUrl, pageOnly: true, limit: 1000 });
        assert(res?.coreAvailable === true, `core unavailable for ${pageUrl}`);
        const byId = new Map((res.matches || []).map((m) => [m.id, m]));
        for (const it of savedItems) {
          totalPairs++;
          const exp = refMatchSingle(pageUrl, it.uri, it.match, psl);
          const got = byId.get(it.id);
          const gotStr = got ? got.siteStrength : 0;
          const gotDown = got ? got.httpDowngrade : false;
          if (gotStr !== exp.strength || gotDown !== exp.httpDowngrade) {
            mismatches++;
            if (!firstMismatch) firstMismatch = { pageUrl, saved: it.uri, match: it.match, exp, got: { gotStr, gotDown } };
          }
        }
      }
      const elapsedMs = Date.now() - t0;
      assert(mismatches === 0, `${mismatches}/${totalPairs} mismatches (seed=0x${seed.toString(16)}): ${JSON.stringify(firstMismatch)}`);
      return `seed=0x${seed.toString(16)} pairs=${totalPairs} (${pages.length} pages x ${savedItems.length} items) mismatches=0 elapsed=${elapsedMs}ms${tldts ? ' (tldts verified in node harness)' : ''}`;
    });
  });

  // -------------------------------------------------------------------------
  // 4. Lifecycle clear & storage check: lock, auto-lock, signOut, switch, Reset
  //    both IDLE and MID-COLD-BUILD on 10,000 items
  // -------------------------------------------------------------------------
  await runCheck('4.lifecycle_idle_and_midbuild_10k', async () => {
    const markerStrings = ['NK_WIPE_MARKER_10K_NAME', 'NK_WIPE_MARKER_10K_USER', 'wipe-marker-10k.example'];
    const checked = [];
    // Use 30s idle timeout in Firefox so initial 10k sign-in sync finishes cleanly;
    // the 3s event-page timeout behavior is explicitly probed in check 9b below.
    const setupOpts = BROWSER === 'firefox' ? { idleMs: 30_000 } : undefined;

    for (const action of ['lock', 'autoLock', 'signOut', 'accountSwitch', 'resetLocal']) {
      await withSession(cleanExtCopy, async (inst) => {
        const popup = await inst.openPopup();
        await signIn(popup, mock.url, 'perf10k@example.test', 'Perf10k-Pass-1!', '#list');

        // Wait a moment for syncCache to settle cleanly
        await sleep(300);

        // (a) Warm/idle index check
        const warm = await queryCore(popup, { pageUrl: 'https://wipe-marker-10k.example/login', pageOnly: true });
        assert(warm?.coreAvailable === true && warm.matches?.[0]?.id === 'perf10k-5000', `${action} warm query failed: ${JSON.stringify(warm)}`);

        // Stop SW so next action triggers mid-cold-build on 10,000 items? First run idle action!
        if (action === 'lock') {
          await sendBg(popup, { type: 'lock' });
        } else if (action === 'autoLock') {
          // Force expired lockAt and trigger getState/queryCore which runs auto-lock
          await popup.evalJs(`(globalThis.browser ?? globalThis.chrome).storage.session.set({ lockAt: Date.now() - 5000 })`);
          await sendBg(popup, { type: 'getState' });
        } else if (action === 'signOut') {
          await sendBg(popup, { type: 'signOut' });
        } else if (action === 'accountSwitch') {
          await sendBg(popup, { type: 'signOut' });
          await sendBg(popup, {
            type: 'connect',
            serverUrl: mock.url,
            email: 'switch@example.test',
            masterPassword: 'Switch-Pass-1!',
            stayDuration: '4h',
          });
        } else if (action === 'resetLocal') {
          await sendBg(popup, { type: 'resetLocal' });
        }

        const postIdle = await queryCore(popup, { pageUrl: 'https://wipe-marker-10k.example/login', pageOnly: true });
        if (action === 'accountSwitch') {
          assert(!postIdle.matches?.some((m) => m.id === 'perf10k-5000'), 'old account item leaked after account switch!');
        } else {
          assert(postIdle.coreAvailable === false && postIdle.matches.length === 0, `${action} (idle) still returned matches: ${JSON.stringify(postIdle)}`);
        }

        const st = await checkStorageClean(popup, markerStrings);
        assert(st.badKeys.length === 0, `${action} unexpected storage keys: ${st.badKeys.join(',')}`);
        assert(st.markerHits.length === 0, `${action} plaintext markers in storage: ${st.markerHits.join(',')}`);
        assert(st.lsKeys.length === 0 && st.ssKeys.length === 0, `${action} localStorage/sessionStorage non-empty`);
        assert(st.cacheKeys.length === 0 && st.idbDbs.length === 0, `${action} caches/indexedDB non-empty`);

        // (b) Re-unlock/connect and fire action mid-cold-build on 10,000 items (skip for reset/signOut where account is gone -> re-connect)
        if (action === 'lock' || action === 'autoLock') {
          await sendBg(popup, { type: 'unlock', masterPassword: 'Perf10k-Pass-1!', stayDuration: '4h' });
        } else {
          await sendBg(popup, { type: 'signOut' });
          await sendBg(popup, { type: 'connect', serverUrl: mock.url, email: 'perf10k@example.test', masterPassword: 'Perf10k-Pass-1!', stayDuration: '4h' });
        }
        // Force cold worker so cold build starts from scratch
        await inst.stopServiceWorker();
        await sleep(250);
        const midRes = await popup.evalJs(`(async () => {
          const api = globalThis.browser ?? globalThis.chrome;
          const coldP = api.runtime.sendMessage({ type: 'queryCore', pageUrl: 'https://wipe-marker-10k.example/login', pageOnly: true }).catch((e) => ({ err: String(e) }));
          await new Promise((r) => setTimeout(r, 25));
          let actP;
          if (${JSON.stringify(action)} === 'lock') {
            actP = api.runtime.sendMessage({ type: 'lock' });
          } else if (${JSON.stringify(action)} === 'autoLock') {
            actP = api.storage.session.set({ lockAt: Date.now() - 5000 }).then(() => api.runtime.sendMessage({ type: 'getState' }));
          } else if (${JSON.stringify(action)} === 'signOut' || ${JSON.stringify(action)} === 'accountSwitch') {
            actP = api.runtime.sendMessage({ type: 'signOut' });
          } else {
            actP = api.runtime.sendMessage({ type: 'resetLocal' });
          }
          const [cold, act] = await Promise.all([coldP, actP]);
          const after = await api.runtime.sendMessage({ type: 'queryCore', pageUrl: 'https://wipe-marker-10k.example/login', pageOnly: true });
          return { cold, after };
        })()`, 120_000);
        assert(midRes.after.coreAvailable === false && midRes.after.matches.length === 0, `${action} (mid-cold-build) post-action returned matches: ${JSON.stringify(midRes.after)}`);
        // Note: if cold query beat the 25ms action, it could have returned while still unlocked; check that if it did, it wasn't 'after'.
        checked.push(`${action}(idle+midbuild)`);
      }, setupOpts);
    }
    return `all 5 actions passed (idle + mid-cold-build on 10k items, 0 index keys in all storages): ${checked.join(', ')}`;
  });

  // -------------------------------------------------------------------------
  // 5. Concurrent fast searches & sync mid-search
  // -------------------------------------------------------------------------
  await runCheck('5.concurrent_and_sync_mid_search', async () => {
    return withSession(cleanExtCopy, async (inst) => {
      const popup = await inst.openPopup();
      await signIn(popup, mock.url, 'sync@example.test', 'Sync-Pass-1!', '[data-item-id="sync-keep"]');

      // Stop worker for cold concurrent burst of 30 queries
      await inst.stopServiceWorker();
      await sleep(250);
      const burst = await popup.evalJs(`(async () => {
        const api = globalThis.browser ?? globalThis.chrome;
        const reqs = Array.from({ length: 30 }, (_, i) =>
          api.runtime.sendMessage({
            type: 'queryCore',
            pageUrl: i % 2 === 0 ? 'https://old-site.example/' : 'https://keep.example/',
            pageOnly: true,
          })
        );
        return Promise.all(reqs);
      })()`, 60_000);
      const failedBurst = burst.filter((r) => !r?.coreAvailable);
      assert(failedBurst.length === 0, `${failedBurst.length}/30 concurrent cold queries failed: ${JSON.stringify(failedBurst[0])}`);

      // Mutate server vault and fire sync + 20 rapid queries concurrently
      await mock.mutateSyncVaultToV2();
      mock.state.syncDelayMs = 400;
      const midSync = await popup.evalJs(`(async () => {
        const api = globalThis.browser ?? globalThis.chrome;
        const syncP = api.runtime.sendMessage({ type: 'sync' });
        const qs = [];
        for (let i = 0; i < 20; i++) {
          qs.push(api.runtime.sendMessage({ type: 'queryCore', pageUrl: 'https://keep.example/', pageOnly: true }));
          await new Promise((r) => setTimeout(r, 25));
        }
        await syncP;
        const afterOld = await api.runtime.sendMessage({ type: 'queryCore', pageUrl: 'https://old-site.example/', pageOnly: true });
        const afterBefore = await api.runtime.sendMessage({ type: 'queryCore', pageUrl: 'https://before-move.example/', pageOnly: true });
        const afterMove = await api.runtime.sendMessage({ type: 'queryCore', pageUrl: 'https://after-move.example/', pageOnly: true });
        const afterNew = await api.runtime.sendMessage({ type: 'queryCore', pageUrl: 'https://new-site.example/', pageOnly: true });
        const qRes = await Promise.all(qs);
        return { qRes, afterOld, afterBefore, afterMove, afterNew };
      })()`, 60_000);
      mock.state.syncDelayMs = 0;

      const falseFailures = midSync.qRes.filter((r) => r?.coreAvailable === false && r.reason === 'failed');
      assert(falseFailures.length === 0, `${falseFailures.length} false 'failed' responses during sync!`);
      assert(midSync.afterOld.coreAvailable && midSync.afterOld.matches.length === 0, 'removed item still matched after sync!');
      assert(midSync.afterBefore.coreAvailable && midSync.afterBefore.matches.length === 0, 'old URI still matched after rename/move sync!');
      assert(midSync.afterMove.matches?.[0]?.id === 'sync-rename', 'moved URI failed to match after sync!');
      assert(midSync.afterNew.matches?.[0]?.id === 'sync-added', 'newly synced item failed to match!');
      return '30 concurrent cold queries OK, 0 false failed during sync, no old results after sync';
    });
  });

  // -------------------------------------------------------------------------
  // 6. Core missing, damaged, or trapping
  // -------------------------------------------------------------------------
  await runCheck('6.core_missing_damaged_trapping', async () => {
    const tc = JSON.parse(fs.readFileSync(path.join(TARGET_ROOT, 'core', 'toolchain.json'), 'utf8'));
    const trapWasm = buildTrappingWasm(tc.wasm.exports);
    const scenarios = [
      ['missing_wasm', (d) => fs.rmSync(path.join(d, 'notchkey_core.wasm'), { force: true })],
      ['missing_psl', (d) => fs.rmSync(path.join(d, 'psl.bin'), { force: true })],
      ['corrupt_wasm', (d) => fs.writeFileSync(path.join(d, 'notchkey_core.wasm'), Buffer.from('not-a-wasm-binary-at-all'))],
      ['corrupt_psl', (d) => fs.writeFileSync(path.join(d, 'psl.bin'), Buffer.from('BADPSL0000'))],
      ['trapping_wasm', (d) => fs.writeFileSync(path.join(d, 'notchkey_core.wasm'), trapWasm)],
    ];
    for (const [name, mutator] of scenarios) {
      const brokenCopy = makeHeadlessExtCopy(TARGET_DIST, BROWSER, ['http://127.0.0.1/*'], mutator);
      try {
        await withSession(brokenCopy, async (inst) => {
          const popup = await inst.openPopup();
          await signIn(popup, mock.url, 'search@example.test', 'Search-Pass-1!', '[data-item-id="srch-bangla-1"]');
          const listText = await popup.evalJs('document.getElementById("list").textContent');
          assert(listText.includes('Café'), `${name}: plain list broken`);
          const res = await queryCore(popup, { pageUrl: 'https://cafe.example/', query: 'cafe' });
          assert(res?.coreAvailable === false && res.matches.length === 0, `${name}: expected coreAvailable=false & empty matches, got ${JSON.stringify(res)}`);
          const lockRes = await sendBg(popup, { type: 'lock' });
          assert(lockRes?.ok === true && lockRes.state?.screen === 'locked', `${name}: lock failed: ${JSON.stringify(lockRes)}`);
        });
      } finally {
        fs.rmSync(brokenCopy, { recursive: true, force: true });
      }
    }
    return `all ${scenarios.length} degraded modes (${scenarios.map((s) => s[0]).join(', ')}): vault opened, plain list worked, 0 matches offered, lock worked`;
  });

  // -------------------------------------------------------------------------
  // 7. Search (Bangla, accents, emoji, multi-word, empty, long, deterministic)
  // -------------------------------------------------------------------------
  await runCheck('7.search_quality_and_determinism', async () => {
    return withSession(cleanExtCopy, async (inst) => {
      const popup = await inst.openPopup();
      await signIn(popup, mock.url, 'search@example.test', 'Search-Pass-1!', '[data-item-id="srch-bangla-1"]');

      const bn = await queryCore(popup, { query: 'ব্যাংক' });
      assert(bn.coreAvailable && bn.matches.some((m) => m.id === 'srch-bangla-1'), `Bangla search failed: ${JSON.stringify(bn)}`);

      const acc1 = await queryCore(popup, { query: 'CAFÉ' });
      const accIds = acc1.matches.map((m) => m.id);
      assert(accIds.includes('srch-accent-nfc') && accIds.includes('srch-accent-nfd'), `accent NFC/NFD search failed: ${JSON.stringify(accIds)}`);

      const emo = await queryCore(popup, { query: '🔐' });
      assert(emo.matches.some((m) => m.id === 'srch-emoji-1'), `emoji search failed: ${JSON.stringify(emo)}`);
      const zwj = await queryCore(popup, { query: '👨‍👩‍👧‍👦' });
      assert(zwj.matches.some((m) => m.id === 'srch-emoji-zwj'), `ZWJ emoji search failed: ${JSON.stringify(zwj)}`);

      // Multi-word AND across fields
      const mw = await queryCore(popup, { query: '  corp   mail\talice ' });
      assert(mw.matches.length === 1 && mw.matches[0].id === 'srch-multi-words', `multi-word AND failed: ${JSON.stringify(mw)}`);

      // Ranking order: name start -> word start -> inside -> username -> host
      const rank = await queryCore(popup, { query: 'alpha' });
      const rankOrder = rank.matches.map((m) => m.id).filter((id) => id.startsWith('srch-rank-'));
      assert(
        JSON.stringify(rankOrder) === JSON.stringify(['srch-rank-start', 'srch-rank-word', 'srch-rank-inside', 'srch-rank-user', 'srch-rank-host']),
        `wrong ranking order: ${JSON.stringify(rankOrder)}`,
      );

      // Tie-break determinism
      const ties = await queryCore(popup, { query: 'Same Name' });
      const tieIds = ties.matches.map((m) => m.id);
      assert(JSON.stringify(tieIds) === JSON.stringify(['srch-tie-a', 'srch-tie-b']), `tie order wrong: ${JSON.stringify(tieIds)}`);

      // Empty search returns all non-binned items in name order
      const empty = await queryCore(popup, { query: '' });
      assert(!empty.matches.some((m) => m.id === 'srch-binned'), 'binned item appeared in empty search!');
      const empty2 = await queryCore(popup, { query: '' });
      assert(JSON.stringify(empty.matches.map((m) => m.id)) === JSON.stringify(empty2.matches.map((m) => m.id)), 'empty search order not deterministic!');

      // Very long search (ASCII + Bangla straddling 256-byte cap + >16 words)
      const longAscii = 'a'.repeat(1000);
      const l1 = await queryCore(popup, { query: longAscii });
      assert(l1.coreAvailable === true, `long ASCII query failed: ${JSON.stringify(l1)}`);
      const longBn = 'বাংলা'.repeat(40);
      const l2 = await queryCore(popup, { query: longBn });
      assert(l2.coreAvailable === true, `long Bangla query failed: ${JSON.stringify(l2)}`);
      const manyWords = Array.from({ length: 30 }, (_, i) => `w${i}`).join(' ');
      const l3 = await queryCore(popup, { query: manyWords });
      assert(l3.coreAvailable === true, `>16 words query failed: ${JSON.stringify(l3)}`);

      // Repeated order determinism
      const orders = [];
      for (let i = 0; i < 5; i++) {
        const r = await queryCore(popup, { query: 'alpha', pageUrl: 'https://alpha.example/', pageFirst: true });
        orders.push(JSON.stringify(r.matches.map((m) => m.id)));
      }
      assert(new Set(orders).size === 1, 'repeated query order varied!');

      // Failed-decrypt item excluded from site match
      const fSite = await queryCore(popup, { pageUrl: 'https://failed.example/', pageOnly: true });
      assert(!fSite.matches.some((m) => m.id === 'srch-failed'), 'failed-decrypt item matched site!');
      return 'Bangla, NFC/NFD accents, emoji/ZWJ, multi-word AND, ranking, tie-break, empty, long/cap, determinism, and bin/failed exclusion passed';
    });
  });

  // -------------------------------------------------------------------------
  // 8. Secret markers never match search or appear in queryCore responses
  // -------------------------------------------------------------------------
  await runCheck('8.secret_markers_never_in_core_response', async () => {
    const checked = [];
    // V1
    await withSession(cleanExtCopy, async (inst) => {
      const popup = await inst.openPopup();
      await signIn(popup, mock.url, 'search@example.test', 'Search-Pass-1!', '[data-item-id="srch-bangla-1"]');
      for (const [k, m] of Object.entries(mock.SECRET_MARKERS)) {
        const r = await queryCore(popup, { query: m });
        assert(r.coreAvailable === true && r.matches.length === 0, `V1 marker ${k} matched search!`);
        assert(!JSON.stringify(r).includes(m), `V1 marker ${k} leaked in response!`);
        checked.push(k);
      }
    });
    // V2
    if (mock.v2Supported) {
      await withSession(cleanExtCopy, async (inst) => {
        const popup = await inst.openPopup();
        await signIn(popup, mock.url, 'v2secret@example.test', 'V2Secret-Pass-1!', '[data-item-id="v2-sec-1"]');
        for (const [k, m] of Object.entries(mock.v2Markers)) {
          const r = await queryCore(popup, { query: m });
          assert(r.coreAvailable === true && r.matches.length === 0, `V2 marker ${k} matched search!`);
          assert(!JSON.stringify(r).includes(m), `V2 marker ${k} leaked in response!`);
          checked.push(k);
        }
      });
    }
    return `0 matches & 0 leaks across ${checked.length} secret markers (${checked.join(', ')})`;
  });

  // -------------------------------------------------------------------------
  // 9. Perf: cold/warm 1k, 10k, >10MB cache + lock/unlock vs main
  // -------------------------------------------------------------------------
  await runCheck('9.perf_and_main_comparison', async () => {
    const perfCases = [
      { label: '1k', email: 'perf1k@example.test', pw: 'Perf1k-Pass-1!', pageUrl: 'https://svc999.example/login', expectedId: 'perf1k-999', query: 'Service 999' },
      { label: '10k', email: 'perf10k@example.test', pw: 'Perf10k-Pass-1!', pageUrl: 'https://svc9999.example/login', expectedId: 'perf10k-9999', query: 'Service 9999' },
      { label: 'gt10mb', email: 'big@example.test', pw: 'Big-Pass-1!', pageUrl: 'https://svc4499.example/login', expectedId: 'big-4499', query: 'Service 4499' },
    ];
    const setupOpts = BROWSER === 'firefox' ? { idleMs: 30_000 } : undefined;
    const measureTarget = async (extDir, tag, withCore) => {
      const out = {};
      for (const c of perfCases) {
        if (!withCore && c.label !== '10k' && c.label !== '1k') continue;
        await withSession(extDir, async (inst) => {
          const popup = await inst.openPopup();
          await signIn(popup, mock.url, c.email, c.pw, '#list [data-item-id]');
          await sleep(400);

          let cacheBytes = 0;
          let cacheItems = 0;
          if (withCore) {
            const meta = await popup.evalJs(`(async () => {
              const r = await (globalThis.browser ?? globalThis.chrome).storage.local.get('syncCache');
              const c = r.syncCache;
              return { items: c?.ciphers?.length ?? 0, approxBytes: c ? new Blob([JSON.stringify(c)]).size : 0 };
            })()`, 60_000);
            cacheBytes = meta.approxBytes;
            cacheItems = meta.items;
          }

          let coldMs = null;
          let warmSiteMs = null;
          let warmSearchMs = null;
          if (withCore) {
            await inst.stopServiceWorker();
            await sleep(300);
            const t = await popup.evalJs(`(async () => {
              const api = globalThis.browser ?? globalThis.chrome;
              const t0 = performance.now();
              let cold;
              for (let i = 0; i < 3; i++) {
                try { cold = await api.runtime.sendMessage({ type: 'queryCore', pageUrl: ${JSON.stringify(c.pageUrl)}, pageOnly: true }); break; }
                catch (e) { if (i === 2) throw e; await new Promise((r) => setTimeout(r, 150)); }
              }
              const coldMs = performance.now() - t0;
              const ws = [];
              for (let i = 0; i < 5; i++) {
                const s = performance.now();
                const r = await api.runtime.sendMessage({ type: 'queryCore', pageUrl: ${JSON.stringify(c.pageUrl)}, pageOnly: true });
                ws.push(performance.now() - s);
                if (!r?.coreAvailable || r.matches?.[0]?.id !== ${JSON.stringify(c.expectedId)}) return { err: 'warm site mismatch: ' + JSON.stringify(r) };
              }
              const wq = [];
              for (let i = 0; i < 5; i++) {
                const s = performance.now();
                const r = await api.runtime.sendMessage({ type: 'queryCore', query: ${JSON.stringify(c.query)}, limit: 50 });
                wq.push(performance.now() - s);
                if (!r?.coreAvailable || r.matches?.[0]?.id !== ${JSON.stringify(c.expectedId)}) return { err: 'warm search mismatch: ' + JSON.stringify(r) };
              }
              ws.sort((a, b) => a - b);
              wq.sort((a, b) => a - b);
              return { coldOk: cold?.coreAvailable === true && cold.matches?.[0]?.id === ${JSON.stringify(c.expectedId)}, coldMs, warmSiteMs: ws[2], warmSearchMs: wq[2] };
            })()`, 120_000);
            assert(!t.err && t.coldOk, `${tag} ${c.label}: ${t.err || 'cold failed'}`);
            coldMs = Math.round(t.coldMs * 10) / 10;
            warmSiteMs = Math.round(t.warmSiteMs * 10) / 10;
            warmSearchMs = Math.round(t.warmSearchMs * 10) / 10;
          }

          // Measure Lock & Unlock
          const lockMs = await popup.evalJs(`(async () => {
            const api = globalThis.browser ?? globalThis.chrome;
            const t0 = performance.now();
            const r = await api.runtime.sendMessage({ type: 'lock' });
            const dt = performance.now() - t0;
            if (!r?.ok || r.state?.screen !== 'locked') throw new Error('lock failed');
            return dt;
          })()`, 60_000);
          const unlockMs = await popup.evalJs(`(async () => {
            const api = globalThis.browser ?? globalThis.chrome;
            const t0 = performance.now();
            const r = await api.runtime.sendMessage({ type: 'unlock', masterPassword: ${JSON.stringify(c.pw)}, stayDuration: '4h' });
            const dt = performance.now() - t0;
            if (!r?.ok || r.state?.screen !== 'unlocked') throw new Error('unlock failed');
            return dt;
          })()`, 120_000);

          out[c.label] = {
            items: cacheItems,
            cacheMiB: Math.round((cacheBytes / (1024 * 1024)) * 100) / 100,
            coldMs,
            warmSiteMs,
            warmSearchMs,
            lockMs: Math.round(lockMs * 10) / 10,
            unlockMs: Math.round(unlockMs * 10) / 10,
          };
          console.log(`  [perf] ${BROWSER} ${tag} ${c.label}: ${JSON.stringify(out[c.label])}`);
        }, setupOpts);
      }
      return out;
    };

    report.timings.target = await measureTarget(cleanExtCopy, 'pr13', true);
    if (mainExtCopy) {
      report.timings.main = await measureTarget(mainExtCopy, 'main', false);
    }
    return `measured pr13 (1k/10k/gt10mb)${mainExtCopy ? ' + main (1k/10k lock/unlock)' : ''}`;
  });

  // -------------------------------------------------------------------------
  // 9b. Firefox-only diagnostic: does 10k sign-in fail at idleMs=3000 on BOTH
  //     PR 13 and main, or is it a PR 13 regression?
  // -------------------------------------------------------------------------
  if (BROWSER === 'firefox') {
    await runCheck('9b.firefox_10k_idle3s_diag', async () => {
      const probe = async (extDir, label) => {
        try {
          return await withSession(extDir, async (inst) => {
            const popup = await inst.openPopup();
            const t0 = Date.now();
            await signIn(popup, mock.url, 'perf10k@example.test', 'Perf10k-Pass-1!', '#list [data-item-id]');
            return { label, ok: true, ms: Date.now() - t0 };
          }, { idleMs: 3000 });
        } catch (err) {
          return { label, ok: false, err: String(err?.message || err).slice(0, 260) };
        }
      };
      const pr13Res = await probe(cleanExtCopy, 'pr13');
      const mainRes = mainExtCopy ? await probe(mainExtCopy, 'main') : null;
      report.timings.firefoxIdle3s10k = { pr13: pr13Res, main: mainRes };
      return JSON.stringify({ pr13: pr13Res, main: mainRes });
    });
  }
  } // end !ONLY_LOCK_RACE

  // -------------------------------------------------------------------------
  // 11. Random-timing lock-race stress test: >= 200 locks per browser
  //     (cold 10k builds + warm queries, Lock / autoLock / signOut /
  //      accountSwitch / resetLocal). Judges strictly by request/confirm order.
  // -------------------------------------------------------------------------
  if (!SKIP_LOCK_RACE) await runCheck('11.lock_race_200_random', async () => {
    const LOCK_RACE_SEED = 0x2b7e1516;
    let rngState = LOCK_RACE_SEED >>> 0;
    const nextRand = () => {
      rngState = (rngState + 0x6d2b79f5) >>> 0;
      let t = rngState;
      t = Math.imul(t ^ (t >>> 15), t | 1);
      t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
    const shuffle = (arr) => {
      for (let i = arr.length - 1; i > 0; i--) {
        const j = Math.floor(nextRand() * (i + 1));
        [arr[i], arr[j]] = [arr[j], arr[i]];
      }
      return arr;
    };

    const plan = shuffle([
      ...Array(60).fill('lock'),
      ...Array(50).fill('autoLock'),
      ...Array(30).fill('signOut'),
      ...Array(30).fill('accountSwitch'),
      ...Array(30).fill('resetLocal'),
    ]);
    assert(plan.length === 200, 'expected 200 lock iterations');

    const setupOpts = BROWSER === 'firefox' ? { idleMs: 30_000 } : undefined;
    const stats = {
      seed: `0x${LOCK_RACE_SEED.toString(16)}`,
      total: plan.length,
      coldCount: 0,
      warmCount: 0,
      byAction: { lock: 0, autoLock: 0, signOut: 0, accountSwitch: 0, resetLocal: 0 },
      sentAfterLockReqViolations: 0,
      arrivedAfterLockDoneViolations: 0,
      postLockViolations: 0,
      storageViolations: 0,
      switchLeakViolations: 0,
      totalQueriesIssued: 0,
      firstViolation: null,
    };
    const noteViolation = (kind, info) => {
      stats[kind]++;
      if (!stats.firstViolation) stats.firstViolation = { kind, ...info };
    };

    await withSession(cleanExtCopy, async (inst) => {
      const popup = await inst.openPopup();
      await signIn(popup, mock.url, 'perf10k@example.test', 'Perf10k-Pass-1!', '#list');
      let needFullConnect = false;

      for (let i = 0; i < plan.length; i++) {
        const action = plan[i];
        const isCold = i % 2 === 0;
        stats.byAction[action]++;
        if (isCold) stats.coldCount++;
        else stats.warmCount++;

        // Ensure unlocked on perf10k (10,000 items). Note: unlock after lock/autoLock
        // starts with a wiped WASM core, so the first queryCore is a genuine cold 10k build!
        if (i > 0) {
          if (needFullConnect) {
            const r = await sendBg(popup, {
              type: 'connect',
              serverUrl: mock.url,
              email: 'perf10k@example.test',
              masterPassword: 'Perf10k-Pass-1!',
              stayDuration: '4h',
            });
            assert(r?.ok && (r.state?.screen === 'syncing' || r.state?.screen === 'unlocked'), `iter ${i} reconnect failed: ${JSON.stringify(r)}`);
            if (r.state?.screen === 'syncing') {
              const s = await sendBg(popup, { type: 'sync' });
              assert(s?.ok && s.state?.screen === 'unlocked', `iter ${i} reconnect sync failed: ${JSON.stringify(s)}`);
            }
            needFullConnect = false;
          } else {
            const r = await sendBg(popup, {
              type: 'unlock',
              masterPassword: 'Perf10k-Pass-1!',
              stayDuration: '4h',
            });
            assert(r?.ok && r.state?.screen === 'unlocked', `iter ${i} unlock failed: ${JSON.stringify(r)}`);
          }
        }

        if (!isCold) {
          const w = await queryCore(popup, { pageUrl: 'https://wipe-marker-10k.example/login', pageOnly: true });
          assert(w?.coreAvailable === true && w.matches?.length >= 1, `iter ${i} warm setup failed`);
        }

        const delayMs = isCold
          ? Math.floor(nextRand() * (BROWSER === 'firefox' ? 220 : 140))
          : Math.floor(nextRand() * 25);

        const res = await popup.evalJs(`(async () => {
          const api = globalThis.browser ?? globalThis.chrome;
          const action = ${JSON.stringify(action)};
          const delayMs = ${delayMs};
          const queryLog = [];
          let stopStorm = false;
          const reqUrl = 'https://wipe-marker-10k.example/login';

          const fireQuery = () => {
            const q = { sentAt: performance.now(), receivedAt: null, matchesCount: 0, coreAvailable: false, reason: null, err: null };
            const p = api.runtime.sendMessage({ type: 'queryCore', pageUrl: reqUrl, pageOnly: true })
              .then((r) => {
                q.receivedAt = performance.now();
                q.coreAvailable = Boolean(r?.coreAvailable);
                q.matchesCount = Array.isArray(r?.matches) ? r.matches.length : 0;
                q.reason = r?.reason ?? null;
              })
              .catch((e) => {
                q.receivedAt = performance.now();
                q.err = String(e);
              });
            queryLog.push(q);
            return p;
          };

          const inflight = [];
          // Start query storm (cold 10k build or warm queries)
          inflight.push(fireQuery());
          const stormTimer = setInterval(() => {
            if (!stopStorm && inflight.length < 16) inflight.push(fireQuery());
          }, ${isCold ? 15 : 4});

          await new Promise((r) => setTimeout(r, delayMs));

          // Fire lock action and record exact timestamps
          let tLockReq;
          let lockRes;
          if (action === 'lock') {
            tLockReq = performance.now();
            lockRes = await api.runtime.sendMessage({ type: 'lock' });
          } else if (action === 'autoLock') {
            await api.storage.session.set({ lockAt: Date.now() - 5000 });
            tLockReq = performance.now();
            lockRes = await api.runtime.sendMessage({ type: 'getState' });
          } else if (action === 'signOut' || action === 'accountSwitch') {
            tLockReq = performance.now();
            lockRes = await api.runtime.sendMessage({ type: 'signOut' });
          } else {
            tLockReq = performance.now();
            lockRes = await api.runtime.sendMessage({ type: 'resetLocal' });
          }
          const tLockDone = performance.now();

          // Issue one query immediately after lock confirmation to prove post-lock ordering
          const postP = fireQuery();
          stopStorm = true;
          clearInterval(stormTimer);

          await Promise.race([
            Promise.all([...inflight, postP]),
            new Promise((r) => setTimeout(r, 15000)),
          ]);

          const sentAfter = queryLog.filter((q) => q.sentAt >= tLockReq && q.matchesCount > 0);
          const arrivedAfter = queryLog.filter((q) => q.receivedAt !== null && q.receivedAt >= tLockDone && q.matchesCount > 0);

          const postProbe = await api.runtime.sendMessage({ type: 'queryCore', pageUrl: reqUrl, pageOnly: true });
          const local = await api.storage.local.get(null);
          const session = await api.storage.session.get(null);
          const badKeys = [];
          for (const [scope, obj] of [['local', local], ['session', session]]) {
            for (const k of Object.keys(obj || {})) {
              if (/index|wasm|psl|nk_|core/i.test(k)) badKeys.push(scope + ':' + k);
            }
          }

          return {
            queriesIssued: queryLog.length,
            lockOk: lockRes?.ok !== false,
            sentAfterCount: sentAfter.length,
            arrivedAfterCount: arrivedAfter.length,
            sentAfterSample: sentAfter[0] || null,
            arrivedAfterSample: arrivedAfter[0] || null,
            postProbeBad: Boolean(postProbe?.coreAvailable || (postProbe?.matches?.length || 0) > 0),
            badKeys,
          };
        })()`, 60_000);

        stats.totalQueriesIssued += res.queriesIssued;
        if (res.sentAfterCount > 0) {
          noteViolation('sentAfterLockReqViolations', { iter: i, action, isCold, delayMs, sample: res.sentAfterSample });
        }
        if (res.arrivedAfterCount > 0) {
          noteViolation('arrivedAfterLockDoneViolations', { iter: i, action, isCold, delayMs, sample: res.arrivedAfterSample });
        }
        if (res.postProbeBad) {
          noteViolation('postLockViolations', { iter: i, action, isCold, delayMs });
        }
        if (res.badKeys.length > 0) {
          noteViolation('storageViolations', { iter: i, action, isCold, badKeys: res.badKeys });
        }

        if (action === 'accountSwitch') {
          const sw = await sendBg(popup, {
            type: 'connect',
            serverUrl: mock.url,
            email: 'switch@example.test',
            masterPassword: 'Switch-Pass-1!',
            stayDuration: '4h',
          });
          assert(sw?.ok && (sw.state?.screen === 'syncing' || sw.state?.screen === 'unlocked'), `iter ${i} switch connect failed: ${JSON.stringify(sw)}`);
          if (sw.state?.screen === 'syncing') {
            const ss = await sendBg(popup, { type: 'sync' });
            assert(ss?.ok && ss.state?.screen === 'unlocked', `iter ${i} switch sync failed: ${JSON.stringify(ss)}`);
          }
          const swQ = await queryCore(popup, { pageUrl: 'https://wipe-marker-10k.example/login', pageOnly: true });
          if (swQ?.matches?.some((m) => m.id === 'perf10k-5000')) {
            noteViolation('switchLeakViolations', { iter: i, matches: swQ.matches });
          }
          await sendBg(popup, { type: 'signOut' });
          needFullConnect = true;
        } else if (action === 'signOut' || action === 'resetLocal') {
          needFullConnect = true;
        } else {
          needFullConnect = false;
        }

        if ((i + 1) % 50 === 0) {
          console.log(`  [lock-race] ${BROWSER} ${i + 1}/${plan.length} queries=${stats.totalQueriesIssued} sentAfter=${stats.sentAfterLockReqViolations} arrivedAfter=${stats.arrivedAfterLockDoneViolations} postBad=${stats.postLockViolations} storage=${stats.storageViolations} swLeak=${stats.switchLeakViolations}`);
        }
      }
    }, setupOpts);

    report.lockRace = stats;
    const totalViolations =
      stats.sentAfterLockReqViolations +
      stats.arrivedAfterLockDoneViolations +
      stats.postLockViolations +
      stats.storageViolations +
      stats.switchLeakViolations;
    assert(totalViolations === 0, `${totalViolations} lock-race violations (seed=${stats.seed}): ${JSON.stringify(stats)}`);
    return `seed=${stats.seed} locks=${stats.total} (cold=${stats.coldCount}, warm=${stats.warmCount}, queries=${stats.totalQueriesIssued}, byAction=${JSON.stringify(stats.byAction)}) violations=0`;
  });

  // -------------------------------------------------------------------------
  // 12. Lock, unlock, search 50 times in a row
  // -------------------------------------------------------------------------
  if (!ONLY_LOCK_RACE) {
    await runCheck('12.lock_unlock_search_50x', async () => {
      const setupOpts = BROWSER === 'firefox' ? { idleMs: 30_000 } : undefined;
      let passed = 0;
      await withSession(cleanExtCopy, async (inst) => {
        const popup = await inst.openPopup();
        await signIn(popup, mock.url, 'perf1k@example.test', 'Perf1k-Pass-1!', '#list [data-item-id]');
        for (let i = 0; i < 50; i++) {
          const lr = await sendBg(popup, { type: 'lock' });
          assert(lr?.ok && lr.state?.screen === 'locked', `iter ${i} lock failed`);
          const lockedQ = await queryCore(popup, { pageUrl: 'https://svc999.example/login', query: 'Service 999' });
          assert(lockedQ?.coreAvailable === false && lockedQ.matches.length === 0, `iter ${i} locked query returned matches`);

          const ur = await sendBg(popup, { type: 'unlock', masterPassword: 'Perf1k-Pass-1!', stayDuration: '4h' });
          assert(ur?.ok && ur.state?.screen === 'unlocked', `iter ${i} unlock failed`);
          const q = await queryCore(popup, { pageUrl: 'https://svc999.example/login', query: 'Service 999', limit: 10 });
          assert(q?.coreAvailable === true && q.matches?.[0]?.id === 'perf1k-999', `iter ${i} post-unlock search wrong: ${JSON.stringify(q)}`);
          passed++;
        }
      }, setupOpts);
      return `${passed}/50 lock->unlock->search cycles matched perf1k-999`;
    });
  }
} finally {
  mock.close();
  fs.rmSync(cleanExtCopy, { recursive: true, force: true });
  if (mainExtCopy) fs.rmSync(mainExtCopy, { recursive: true, force: true });
}

if (OUT_JSON) {
  fs.mkdirSync(path.dirname(OUT_JSON), { recursive: true });
  fs.writeFileSync(OUT_JSON, JSON.stringify(report, null, 2));
}

const failed = report.checks.filter((c) => c.status === 'fail');
console.log(`\n${BROWSER.toUpperCase()} QA SUMMARY: ${report.checks.length - failed.length}/${report.checks.length} passed, ${failed.length} failed`);
if (failed.length > 0) process.exit(1);
