/**
 * Diagnostic repro for:
 *   chrome-damaged-restart-16kb-trace-responsive-and-heals
 *   ERROR: 16kb-trace healed write did not survive restart: null
 *
 * Made-up accounts only. Logs storageGen, nk-gen, nk-clean, OPFS entries,
 * stopChromeClean timing/exit details, and whether a post-failure write heals.
 */
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import esbuild from 'esbuild';
import { launchBrowserSession } from './browser.mjs';
import { FaultProxy } from './fault-proxy.mjs';
import { KDF, waitForServer } from './seed.mjs';

const args = process.argv.slice(2);
const arg = (k, d) => {
  const i = args.indexOf(k);
  return i >= 0 && args[i + 1] ? args[i + 1] : d;
};

const MODE = arg('--mode', 'ext'); // ext | control
const LABEL = arg('--label', 'main');
const DIST_DIR = arg('--dist', path.join(process.cwd(), 'dist', 'chrome'));
const TRIALS = Number.parseInt(arg('--trials', '10'), 10);
const FREE_BYTES_LIST = arg('--free-bytes', '16384')
  .split(',')
  .map((s) => Number.parseInt(s.trim(), 10))
  .filter((n) => Number.isFinite(n) && n >= 0);
const REPORT_PATH = arg('--report', `qa-evidence/repro-${LABEL}.json`);
const VW_URL = (process.env.VAULTWARDEN_URL || 'http://127.0.0.1:18080').replace(/\/+$/, '');
const SMALL_DISK = process.env.SMALL_DISK || '';
const PROXY_PORT = Number.parseInt(arg('--proxy-port', '19183'), 10);
const ROOT = process.cwd();

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function waitUntil(fn, timeoutMs = 15000, stepMs = 120) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    try { if (await fn()) return true; } catch {}
    await sleep(stepMs);
  }
  return false;
}
function log(msg) {
  process.stdout.write(`[REPRO-${LABEL}] ${msg}\n`);
}
function expect(cond, msg) {
  if (!cond) throw new Error(msg);
}

let keepFullTimer = null;
let fillerIdx = 0;
function fillDiskChunk(filePath, maxBytes = Infinity) {
  const chunk = Buffer.alloc(1024 * 1024, 0x58);
  let fd;
  let written = 0;
  try {
    fd = fs.openSync(filePath, 'w');
    while (written < maxBytes) {
      const toWrite = Math.min(chunk.length, maxBytes - written);
      try {
        fs.writeSync(fd, chunk, 0, toWrite);
        written += toWrite;
      } catch {
        break;
      }
    }
    if (maxBytes === Infinity) {
      const small = Buffer.alloc(4096, 0x59);
      for (let i = 0; i < 512; i++) {
        try { fs.writeSync(fd, small); } catch { break; }
      }
    }
  } finally {
    if (fd !== undefined) { try { fs.closeSync(fd); } catch {} }
  }
}
function topUpSmallDisk() {
  if (!SMALL_DISK) return;
  try {
    if (fs.statfsSync(SMALL_DISK).bfree > 0) fillDiskChunk(path.join(SMALL_DISK, `qa-filler-${fillerIdx++}`));
  } catch {}
}
function leaveFreeBytes(freeBytes) {
  expect(Boolean(SMALL_DISK), 'SMALL_DISK not set');
  freeSmallDisk();
  const st = fs.statfsSync(SMALL_DISK);
  const avail = st.bavail * st.bsize;
  fillDiskChunk(path.join(SMALL_DISK, 'qa-filler-cap'), Math.max(0, avail - freeBytes));
}
function freeSmallDisk() {
  if (keepFullTimer) { clearInterval(keepFullTimer); keepFullTimer = null; }
  if (!SMALL_DISK) return;
  try {
    for (const f of fs.readdirSync(SMALL_DISK)) {
      if (f.startsWith('qa-filler-')) { try { fs.rmSync(path.join(SMALL_DISK, f), { force: true }); } catch {} }
    }
  } catch {}
}
function freeBytesNow() {
  try { const s = fs.statfsSync(SMALL_DISK); return s.bavail * s.bsize; } catch { return -1; }
}
async function fillUntilRefused(page) {
  expect(Boolean(SMALL_DISK), 'SMALL_DISK not set');
  keepFullTimer ??= setInterval(topUpSmallDisk, 10);
  topUpSmallDisk();
  for (let i = 0, refused = 0; i < 400; i++) {
    topUpSmallDisk();
    const ok = await page.eval(
      `chrome.storage.local.set({ ['__qaPad' + Date.now() + '_' + Math.random()]: 'x'.repeat(700) }).then(() => true, () => false)`,
    ).catch(() => false);
    refused = ok ? 0 : refused + 1;
    if (refused >= 2) return i + 1;
    await sleep(25);
  }
  throw new Error('storage.local.set never refused on SMALL_DISK');
}

async function stopChromeCleanTracked(session, tag) {
  const t0 = Date.now();
  const proc = session.proc;
  const cdp = session.cdp;
  session.proc = null;
  session.cdp = null;
  let cdpStatus = 'no-cdp';
  let cdpCloseMs = 0;
  try {
    if (cdp) {
      const ct0 = Date.now();
      cdpStatus = await Promise.race([
        cdp.send('Browser.close').then(() => 'ok', (e) => `err:${e?.message || e}`),
        sleep(3000).then(() => 'timeout-3000ms'),
      ]);
      cdpCloseMs = Date.now() - ct0;
      cdp.close();
    }
  } catch (e) {
    cdpStatus = `throw:${e?.message || e}`;
  }
  let usedSigkill = false;
  let exitCode = null;
  let signalCode = null;
  if (proc) {
    for (let i = 0; i < 200 && proc.exitCode === null && proc.signalCode === null; i++) await sleep(50);
    if (proc.exitCode === null && proc.signalCode === null) {
      usedSigkill = true;
      try { proc.kill('SIGKILL'); } catch {}
      for (let i = 0; i < 40 && proc.exitCode === null && proc.signalCode === null; i++) await sleep(50);
    }
    exitCode = proc.exitCode;
    signalCode = proc.signalCode;
  }
  const totalMs = Date.now() - t0;
  await sleep(300);
  return { tag, cdpStatus, cdpCloseMs, usedSigkill, exitCode, signalCode, totalMs };
}

async function restartTracked(session, tag) {
  const stopInfo = await stopChromeCleanTracked(session, tag);
  await session.launch();
  return stopInfo;
}

async function readProbe(page) {
  return await page.eval(`(async () => {
    const loc = await chrome.storage.local.get(['storageGen', 'prefs', 'stateEpoch', 'account', 'signingOut', 'lockReason']);
    let opfs = [];
    let nkGen = null;
    let hasClean = false;
    let opfsErr = null;
    try {
      const r = await navigator.storage.getDirectory();
      for await (const [k] of r.entries()) opfs.push(k);
      opfs.sort();
      hasClean = opfs.includes('nk-clean');
      if (opfs.includes('nk-gen')) {
        const fh = await r.getFileHandle('nk-gen');
        nkGen = await (await fh.getFile()).text();
      }
    } catch (e) {
      opfsErr = String(e?.message || e);
    }
    return {
      storageGen: loc.storageGen ?? null,
      theme: loc.prefs?.theme ?? null,
      stayDuration: loc.prefs?.stayDuration ?? null,
      stateEpoch: loc.stateEpoch ?? null,
      hasAccount: Boolean(loc.account),
      signingOut: Boolean(loc.signingOut),
      lockReason: loc.lockReason ?? null,
      opfs,
      hasClean,
      nkGen,
      opfsErr,
    };
  })()`);
}

function makeExtCopy(srcDir, traceBgPrepend) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), `nk-repro-${LABEL}-`));
  fs.cpSync(srcDir, tmp, { recursive: true });
  const mPath = path.join(tmp, 'manifest.json');
  const m = JSON.parse(fs.readFileSync(mPath, 'utf8'));
  m.host_permissions = ['http://127.0.0.1/*'];
  fs.writeFileSync(mPath, JSON.stringify(m, null, 2));
  const bgPath = path.join(tmp, 'background.js');
  if (traceBgPrepend) {
    fs.writeFileSync(bgPath, traceBgPrepend + '\n' + fs.readFileSync(bgPath, 'utf8'));
  }
  return tmp;
}

function makeControlExt() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), `nk-repro-ctrl-`));
  fs.writeFileSync(
    path.join(tmp, 'manifest.json'),
    JSON.stringify({
      manifest_version: 3,
      name: 'Plain Storage Control',
      version: '0.0.1',
      permissions: ['storage'],
      background: { service_worker: 'background.js', type: 'module' },
      action: { default_popup: 'popup.html' },
    }, null, 2),
  );
  fs.writeFileSync(
    path.join(tmp, 'background.js'),
    `chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
      (async () => {
        if (msg?.type === 'writePrefs') {
          await chrome.storage.local.set({ prefs: { theme: msg.theme }, storageGen: msg.gen });
          const r = await navigator.storage.getDirectory();
          const fh = await r.getFileHandle('nk-gen', { create: true });
          const w = await fh.createWritable();
          await w.write(String(msg.gen));
          await w.close();
          sendResponse({ ok: true });
          return;
        }
        if (msg?.type === 'clearAndRestore') {
          const all = await chrome.storage.local.get(null);
          await chrome.storage.local.clear();
          if (Object.keys(all).length > 0) await chrome.storage.local.set(all);
          sendResponse({ ok: true });
          return;
        }
        sendResponse({ ok: false });
      })().catch((e) => sendResponse({ ok: false, error: String(e?.message || e) }));
      return true;
    });\n`,
  );
  fs.writeFileSync(
    path.join(tmp, 'popup.html'),
    `<!doctype html><html><body><div id="app">Plain control popup ready</div></body></html>\n`,
  );
  return tmp;
}

function buildTracePrepend(logPort) {
  return `(() => {
    const L = (m) => { fetch('http://127.0.0.1:${logPort}/?m=' + encodeURIComponent(m)).catch(() => {}); };
    const wrapP = (op, info, p) => {
      L('START ' + op + ' ' + info);
      return Promise.resolve(p).then(
        (v) => { L('OK ' + op + ' ' + info); return v; },
        (err) => { L('ERR ' + op + ' ' + info + ' ' + (err?.name || String(err))); throw err; },
      );
    };
    const wrapDir = (dir) => new Proxy(dir, {
      get(t, prop) {
        const v = t[prop];
        if (typeof v !== 'function') return v;
        if (prop === 'getFileHandle') return async (name, opts) => wrapFh(name, await wrapP('getFileHandle', name + (opts?.create ? ':c' : ''), v.call(t, name, opts)));
        if (prop === 'removeEntry') return (name, opts) => wrapP('removeEntry', name, v.call(t, name, opts));
        return v.bind(t);
      },
    });
    const wrapFh = (name, fh) => new Proxy(fh, {
      get(t, prop) {
        const v = t[prop];
        if (typeof v !== 'function') return v;
        if (prop === 'createWritable') return async (opts) => wrapW(name, await wrapP('createWritable', name, v.call(t, opts)));
        if (prop === 'getFile') return () => wrapP('getFile', name, v.call(t));
        if (prop === 'move') return (dest) => wrapP('move', name + '->' + dest, v.call(t, dest));
        return v.bind(t);
      },
    });
    const wrapW = (name, w) => new Proxy(w, {
      get(t, prop) {
        const v = t[prop];
        if (typeof v !== 'function') return v;
        if (prop === 'write') return (...a) => wrapP('w.write', name + (typeof a[0] === 'string' && a[0].length <= 20 ? ':' + a[0] : ''), v.apply(t, a));
        if (prop === 'close' || prop === 'abort') return (...a) => wrapP('w.' + prop, name, v.apply(t, a));
        return v.bind(t);
      },
    });
    if (navigator.storage?.getDirectory) {
      const origGetDir = navigator.storage.getDirectory.bind(navigator.storage);
      navigator.storage.getDirectory = async () => wrapDir(await wrapP('getDirectory', '', origGetDir()));
    }
    for (const m of ['get', 'set', 'remove', 'clear']) {
      const orig = chrome.storage.local[m].bind(chrome.storage.local);
      chrome.storage.local[m] = (...a) => {
        let info = '';
        if (m === 'set' && a[0]) {
          info = Object.keys(a[0]).map((k) => k === 'storageGen' ? 'storageGen=' + a[0][k] : (k === 'prefs' ? 'prefs.theme=' + a[0][k]?.theme : k)).join(',');
        } else if (typeof a[0] === 'string') {
          info = a[0];
        } else if (Array.isArray(a[0])) {
          info = a[0].join(',');
        }
        return wrapP('local.' + m, info, orig(...a));
      };
    }
    for (const m of ['get', 'set', 'remove', 'clear']) {
      const orig = chrome.storage.session[m].bind(chrome.storage.session);
      chrome.storage.session[m] = (...a) => wrapP('session.' + m, m === 'set' ? Object.keys(a[0] || {}).join(',') : '', orig(...a));
    }
    const origFetch = globalThis.fetch.bind(globalThis);
    globalThis.fetch = (input, init) => {
      const u = String(input);
      if (u.startsWith('http://127.0.0.1:${logPort}/')) return origFetch(input, init);
      return wrapP('fetch', u, origFetch(input, init));
    };
    L('SW_BOOT');
  })();`;
}

async function buildCryptoBundle() {
  const outDir = path.join(ROOT, 'out');
  fs.mkdirSync(outDir, { recursive: true });
  const bundlePath = path.join(outDir, `qa-repro-crypto-${LABEL}.mjs`);
  await esbuild.build({
    stdin: {
      contents: `export * from './src/crypto/bytes.ts';
export * from './src/crypto/kdf.ts';
export * from './src/crypto/enc-v1.ts';
export * from './src/crypto/cose.ts';
export * from './src/crypto/vault.ts';
export * from './src/api/client.ts';`,
      resolveDir: ROOT,
      loader: 'ts',
    },
    bundle: true,
    format: 'esm',
    platform: 'node',
    target: 'node20',
    packages: 'external',
    outfile: bundlePath,
  });
  return await import(pathToFileURL(bundlePath).href);
}
async function fetchJson(url, opts = {}) {
  const res = await fetch(url, opts);
  const text = await res.text();
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch {}
  return { ok: res.ok, status: res.status, text, json };
}
async function createOneAccount(app, { email, password, items }) {
  const kdf = KDF.pbkdf2;
  const masterKey = await app.deriveMasterKey(password, email, kdf);
  const stretched = await app.stretchMasterKey(masterKey);
  const masterPasswordHash = await app.hashMasterPassword(masterKey, password);
  const rawUserKey = crypto.getRandomValues(new Uint8Array(64));
  const userSymmetricKey = await app.encryptV1(rawUserKey, stretched);
  const kp = await crypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-1' },
    true,
    ['encrypt', 'decrypt'],
  );
  const pubSpki = new Uint8Array(await crypto.subtle.exportKey('spki', kp.publicKey));
  const privPkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', kp.privateKey));
  const encryptedPrivateKey = await app.encryptV1(privPkcs8, rawUserKey);
  const ver = await fetchJson(VW_URL + '/identity/accounts/register/send-verification-email', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, name: 'QA Repro', receiveMarketingEmails: false }),
  });
  expect(ver.ok, `send-verification-email failed: ${ver.status}`);
  let emailVerificationToken = ver.text.replace(/^"|"$/g, '');
  if (ver.json && typeof ver.json === 'string') emailVerificationToken = ver.json;
  else if (ver.json && typeof ver.json.token === 'string') emailVerificationToken = ver.json.token;
  const reg = await fetchJson(VW_URL + '/identity/accounts/register/finish', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email,
      name: 'QA Repro',
      masterPasswordHash,
      masterPasswordHint: null,
      emailVerificationToken,
      kdf: kdf.kdf,
      kdfIterations: kdf.iterations,
      kdfMemory: null,
      kdfParallelism: null,
      userSymmetricKey,
      userAsymmetricKeys: { publicKey: app.bytesToBase64(pubSpki), encryptedPrivateKey },
    }),
  });
  expect(reg.ok, `register/finish failed: ${reg.status} ${reg.text.slice(0, 180)}`);
  const tok = await app.requestPasswordToken({ serverUrl: VW_URL, email, passwordHash: masterPasswordHash, deviceId: crypto.randomUUID() });
  const userKey = { version: 1, rawKey: rawUserKey };
  for (const item of items) {
    const body = {
      type: 1,
      name: await app.encryptV1(app.utf8ToBytes(item.name), userKey.rawKey),
      login: {
        username: await app.encryptV1(app.utf8ToBytes(item.username), userKey.rawKey),
        password: await app.encryptV1(app.utf8ToBytes(item.password), userKey.rawKey),
        uris: item.uri ? [{ uri: await app.encryptV1(app.utf8ToBytes(item.uri), userKey.rawKey), match: null }] : [],
      },
    };
    const r = await fetchJson(VW_URL + '/api/ciphers', {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + tok.accessToken, 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    expect(r.ok, `postCipher failed: ${r.status}`);
  }
  return { email, password, kdf, accessToken: tok.accessToken, userKey };
}

const getState = (p) => p.eval(`chrome.runtime.sendMessage({ type: 'getState' })`).catch(() => null);
async function connectViaUi(page, serverUrl, acct) {
  await page.waitForSelector('#sf', 15000);
  await page.fill('#srv', serverUrl);
  await page.fill('#em', acct.email);
  await page.fill('#mp', acct.password);
  await page.click('#sf button[type=submit]');
  const ok = await waitUntil(async () => (await getState(page))?.state?.screen === 'unlocked', 45000, 200);
  expect(ok, `connectViaUi failed for ${acct.email}`);
  await page.waitForSelector('#list', 15000);
}
async function withBrowser(extDir, fn) {
  const profileDir = fs.mkdtempSync(path.join(SMALL_DISK || os.tmpdir(), `nk-repro-prof-`));
  let session = null;
  try {
    const launched = await launchBrowserSession('chrome', { extDir, profileDir, headless: true });
    session = launched.session;
    return await fn({ session, popup: launched.popup, profileDir });
  } finally {
    freeSmallDisk();
    try { if (session) await session.stop(); } catch {}
    try { fs.rmSync(profileDir, { recursive: true, force: true }); } catch {}
  }
}

async function runControl() {
  const ctrlExt = makeControlExt();
  const report = { mode: 'control', label: LABEL, trials: TRIALS, scenarios: {} };
  try {
    for (const scenario of ['healthy', 'damaged-no-heal', 'damaged-cleared']) {
      const outcomes = [];
      for (let i = 1; i <= TRIALS; i++) {
        try {
          const res = await withBrowser(ctrlExt, async ({ session, popup }) => {
            let damageInfo = null;
            if (scenario !== 'healthy') {
              const pads = await fillUntilRefused(popup);
              const setRes = await popup.eval(`chrome.runtime.sendMessage({ type: 'writePrefs', theme: 'light', gen: 1 })`);
              freeSmallDisk();
              const stop1 = await restartTracked(session, `ctrl-${scenario}-${i}-r1`);
              const p2 = await session.openFreshPopup();
              damageInfo = { pads, setRes, stop1, afterR1: await readProbe(p2) };
              if (scenario === 'damaged-cleared') {
                await p2.eval(`chrome.runtime.sendMessage({ type: 'clearAndRestore' })`);
              }
            }
            const p = session.popup ? await session.openFreshPopup() : await session.openPopup();
            const beforeWrite = await readProbe(p);
            const wr = await p.eval(`chrome.runtime.sendMessage({ type: 'writePrefs', theme: 'dark', gen: 2 })`);
            const afterWrite = await readProbe(p);
            const stop2 = await restartTracked(session, `ctrl-${scenario}-${i}-r2`);
            const p3 = await session.openFreshPopup();
            const afterR2 = await readProbe(p3);
            const survived = afterR2.theme === 'dark';
            return { trial: i, survived, damageInfo, beforeWrite, wr, afterWrite, stop2, afterR2 };
          });
          outcomes.push(res);
          log(`ctrl/${scenario} #${i}: survived=${res.survived} theme=${res.afterR2.theme} storageGen=${res.afterR2.storageGen} nkGen=${res.afterR2.nkGen} stop=${res.stop2.cdpStatus}/${res.stop2.usedSigkill ? 'SIGKILL' : 'clean'}/${res.stop2.totalMs}ms`);
        } catch (err) {
          outcomes.push({ trial: i, survived: null, error: String(err?.message || err) });
          log(`ctrl/${scenario} #${i}: ERROR ${err?.message || err}`);
        } finally {
          freeSmallDisk();
        }
      }
      const failCount = outcomes.filter((o) => o.survived === false).length;
      const errCount = outcomes.filter((o) => o.survived === null).length;
      report.scenarios[scenario] = { total: TRIALS, fail: failCount, err: errCount, pass: TRIALS - failCount - errCount, outcomes };
      log(`SUMMARY ctrl/${scenario}: ${TRIALS - failCount - errCount}/${TRIALS} passed, ${failCount} failed, ${errCount} errors`);
    }
  } finally {
    try { fs.rmSync(ctrlExt, { recursive: true, force: true }); } catch {}
  }
  fs.mkdirSync(path.dirname(REPORT_PATH), { recursive: true });
  fs.writeFileSync(REPORT_PATH, JSON.stringify(report, null, 2));
}

async function runExtensionTrials() {
  await waitForServer(VW_URL, 60000);
  const proxy = new FaultProxy({ listenPort: PROXY_PORT, targetBase: VW_URL });
  await proxy.start();
  const app = await buildCryptoBundle();
  let logT0 = Date.now();
  let currentTrace = [];
  const logSrv = http.createServer((req, res) => {
    const u = new URL(req.url || '/', 'http://127.0.0.1');
    const msg = u.searchParams.get('m') || '';
    currentTrace.push(`[+${Date.now() - logT0}ms] ${msg}`);
    res.writeHead(200, { 'Access-Control-Allow-Origin': '*' });
    res.end('ok');
  });
  await new Promise((r) => logSrv.listen(0, '127.0.0.1', r));
  const logPort = logSrv.address().port;
  const traceExtDir = makeExtCopy(DIST_DIR, buildTracePrepend(logPort));
  const tag = `${LABEL}.${Date.now().toString(36)}`;
  const outcomes = [];

  try {
    for (let t = 0; t < FREE_BYTES_LIST.length; t++) {
      const freeBytes = FREE_BYTES_LIST[t];
      for (let j = 1; j <= TRIALS; j++) {
        const i = t * TRIALS + j;
        currentTrace = [];
        logT0 = Date.now();
        const acct = await createOneAccount(app, {
          email: `qa.rw.${i}.${tag}@example.test`,
          password: `QaRw-${i}-Pw-2026!`,
          items: [{ name: `RwItem ${i}`, username: `u.${i}@example.test`, password: `Ip-${i}!`, uri: `https://rw-${i}.example.test` }],
        });
        let rec;
        try {
          rec = await withBrowser(traceExtDir, async ({ session, popup }) => {
            // Phase 1: exact 16kb-trace preamble (varied freeBytes), plus healthy lock/unlock timing
            await connectViaUi(popup, proxy.url, acct);
            const tLock0 = Date.now();
            await popup.eval(`chrome.runtime.sendMessage({ type: 'lock' })`);
            const lockMs = Date.now() - tLock0;
            const tUnlock0 = Date.now();
            const unHealthy = await popup.eval(`chrome.runtime.sendMessage({ type: 'unlock', masterPassword: ${JSON.stringify(acct.password)}, stayDuration: '4h' })`);
            const unlockMs = Date.now() - tUnlock0;
            expect(unHealthy?.ok === true, 'healthy unlock timing probe failed');

            await fillUntilRefused(popup);
            await popup.eval(`chrome.runtime.sendMessage({ type: 'setTheme', theme: 'dark' }).catch(() => null)`);
            freeSmallDisk();
            await popup.eval(`(async () => { const r = await navigator.storage.getDirectory(); await r.removeEntry('nk-clean').catch(() => {}); })()`);
            const stop1 = await restartTracked(session, `t${i}-r1`);
            leaveFreeBytes(freeBytes);
            if (freeBytes === 0) keepFullTimer ??= setInterval(topUpSmallDisk, 10);
            const p = await session.openFreshPopup();
            const opResults = {};
            for (const [name, expr] of [
              ['getState', `chrome.runtime.sendMessage({ type: 'getState' })`],
              ['unlock', `chrome.runtime.sendMessage({ type: 'unlock', masterPassword: ${JSON.stringify(acct.password)}, stayDuration: '4h' })`],
              ['lock', `chrome.runtime.sendMessage({ type: 'lock' })`],
              ['signOut', `chrome.runtime.sendMessage({ type: 'signOut' })`],
              ['resetLocal', `chrome.runtime.sendMessage({ type: 'resetLocal' })`],
            ]) {
              opResults[name] = await Promise.race([
                p.eval(expr).then((r) => ({ ok: r?.ok ?? null, err: r?.error || '' })),
                sleep(6000).then(() => ({ ok: false, err: 'TIMEOUT' })),
              ]);
            }
            freeSmallDisk();

            // Phase 2: exact heal-after-damage sequence with full probes
            const stop2 = await restartTracked(session, `t${i}-r2`);
            let p2 = await session.openFreshPopup();
            await p2.waitForSelector('#sf', 15000);
            await connectViaUi(p2, proxy.url, acct);
            const probeAfterConnect = await readProbe(p2);

            const traceMarkPreDamage = currentTrace.length;
            const pads = await fillUntilRefused(p2);
            const dmgWriteRes = await p2.eval(`chrome.runtime.sendMessage({ type: 'setTheme', theme: 'dark' }).catch((e) => ({ ok: false, error: String(e) }))`);
            freeSmallDisk();
            const probeAfterDamage = await readProbe(p2);

            const stop3 = await restartTracked(session, `t${i}-r3-after-damage`);
            p2 = await session.openFreshPopup();
            await p2.waitForSelector('#uf', 15000);
            const probeAfterR3 = await readProbe(p2);

            const traceMarkPreHealWrite = currentTrace.length;
            const wr = await p2.eval(`chrome.runtime.sendMessage({ type: 'setTheme', theme: 'dark' })`);
            const probeAfterHealWrite = await readProbe(p2);

            const stop4 = await restartTracked(session, `t${i}-r4-after-heal-write`);
            const p3 = await session.openFreshPopup();
            const probeAfterR4BeforeGetState = await readProbe(p3);
            const st3Resp = await getState(p3);
            const st3Theme = st3Resp?.state?.theme ?? null;
            const probeAfterR4AfterGetState = await readProbe(p3);

            const survived = st3Theme === 'dark';
            let followUp = null;
            if (!survived) {
              const traceMarkFollowUp = currentTrace.length;
              const fuRes = await p3.eval(`chrome.runtime.sendMessage({ type: 'setTheme', theme: 'light' })`);
              const probeAfterFollowUp = await readProbe(p3);
              const fuTrace = currentTrace.slice(traceMarkFollowUp);
              followUp = { fuRes, probeAfterFollowUp, didClearOnFollowUp: fuTrace.some((l) => l.includes('START local.clear')), fuTrace };
            }

            const damageTrace = currentTrace.slice(traceMarkPreDamage, traceMarkPreHealWrite);
            const healWriteAndR4Trace = currentTrace.slice(traceMarkPreHealWrite);
            const damageHadQuotaErr = damageTrace.some((l) => l.includes('ERR w.write nk-gen') && l.includes('QuotaExceededError'));
            const damageHadLocalSetErr = damageTrace.some((l) => l.includes('ERR local.set'));
            const damageRemovedClean = damageTrace.some((l) => l.includes('START removeEntry nk-clean'));
            const swBootIdx = healWriteAndR4Trace.findIndex((l) => l.includes('SW_BOOT'));
            const healWriteDidClear = healWriteAndR4Trace.slice(0, swBootIdx >= 0 ? swBootIdx : healWriteAndR4Trace.length).some((l) => l.includes('START local.clear'));
            const dmgLocalOkAndGenOk = dmgWriteRes?.ok === true && !damageHadQuotaErr;
            const dmgLogRolledBackAfterR3 = probeAfterDamage.storageGen !== null && probeAfterR3.storageGen !== null && probeAfterR3.storageGen < probeAfterDamage.storageGen;

            return {
              trial: i,
              freeBytes,
              lockMs,
              unlockMs,
              survived,
              st3Theme,
              pads,
              dmgWriteOk: dmgWriteRes?.ok ?? null,
              wrOk: wr?.ok ?? null,
              damageHadQuotaErr,
              damageHadLocalSetErr,
              damageRemovedClean,
              dmgLocalOkAndGenOk,
              dmgLogRolledBackAfterR3,
              healWriteDidClear,
              probeAfterConnect,
              probeAfterDamage,
              probeAfterR3,
              probeAfterHealWrite,
              probeAfterR4BeforeGetState,
              probeAfterR4AfterGetState,
              stop1, stop2, stop3, stop4,
              opResults,
              followUp,
              damageTrace: survived ? undefined : damageTrace,
              healWriteAndR4Trace: survived ? undefined : healWriteAndR4Trace,
            };
          });
        } catch (err) {
          outcomes.push({ trial: i, freeBytes, survived: null, error: String(err?.message || err) });
          log(`trial #${i} (${freeBytes}B): ERROR ${err?.message || err}`);
          proxy.reset();
          freeSmallDisk();
          continue;
        }
        outcomes.push(rec);
        log(
          `trial #${i} (${freeBytes}B): survived=${rec.survived} st3Theme=${rec.st3Theme} ` +
          `lockMs=${rec.lockMs} unlockMs=${rec.unlockMs} ` +
          `dmgOk=${rec.dmgWriteOk} dmgQuota=${rec.damageHadQuotaErr} dmgRmClean=${rec.damageRemovedClean} ` +
          `rolledBack=${rec.dmgLogRolledBackAfterR3} ` +
          `postDmg[g=${rec.probeAfterDamage.storageGen},nk=${rec.probeAfterDamage.nkGen},cl=${rec.probeAfterDamage.hasClean}] ` +
          `postR3[g=${rec.probeAfterR3.storageGen},nk=${rec.probeAfterR3.nkGen},cl=${rec.probeAfterR3.hasClean}] ` +
          `healClear=${rec.healWriteDidClear} ` +
          `postR4[g=${rec.probeAfterR4AfterGetState.storageGen},nk=${rec.probeAfterR4AfterGetState.nkGen},t=${rec.probeAfterR4AfterGetState.theme}]` +
          (rec.followUp ? ` fuClear=${rec.followUp.didClearOnFollowUp}` : ''),
        );
        if (!rec.survived) {
          log(`--- FAIL TRACE #${i} damageTrace ---`);
          for (const l of rec.damageTrace || []) log(`  ${l}`);
          log(`--- FAIL TRACE #${i} healWriteAndR4Trace ---`);
          for (const l of rec.healWriteAndR4Trace || []) log(`  ${l}`);
        }
        proxy.reset();
        freeSmallDisk();
      }
    }
  } finally {
    logSrv.close();
    await proxy.stop().catch(() => {});
    try { fs.rmSync(traceExtDir, { recursive: true, force: true }); } catch {}
  }

  const okOutcomes = outcomes.filter((o) => o.survived !== null);
  const fail = outcomes.filter((o) => o.survived === false).length;
  const err = outcomes.filter((o) => o.survived === null).length;
  const median = (arr) => {
    if (!arr.length) return null;
    const s = [...arr].sort((a, b) => a - b);
    return s[Math.floor(s.length / 2)];
  };
  const dmgOkGenOk = okOutcomes.filter((o) => o.dmgLocalOkAndGenOk);
  const summary = {
    mode: 'ext',
    label: LABEL,
    total: outcomes.length,
    pass: okOutcomes.length - fail,
    fail,
    err,
    medianLockMs: median(okOutcomes.map((o) => o.lockMs)),
    medianUnlockMs: median(okOutcomes.map((o) => o.unlockMs)),
    failWithDmgQuotaErr: outcomes.filter((o) => o.survived === false && o.damageHadQuotaErr).length,
    failWithHealClear: outcomes.filter((o) => o.survived === false && o.healWriteDidClear).length,
    failWithFollowUpClear: outcomes.filter((o) => o.survived === false && o.followUp?.didClearOnFollowUp).length,
    passWithDmgQuotaErr: outcomes.filter((o) => o.survived === true && o.damageHadQuotaErr).length,
    passWithDmgQuotaErrAndRmClean: outcomes.filter((o) => o.survived === true && o.damageHadQuotaErr && o.damageRemovedClean).length,
    passWithHealClear: outcomes.filter((o) => o.survived === true && o.healWriteDidClear).length,
    dmgLocalOkAndGenOkTotal: dmgOkGenOk.length,
    dmgLocalOkAndGenOkRolledBack: dmgOkGenOk.filter((o) => o.dmgLogRolledBackAfterR3).length,
    dmgLocalOkAndGenOkLostFirstWrite: dmgOkGenOk.filter((o) => o.survived === false).length,
    dmgLocalOkAndGenOkDidNotHeal: dmgOkGenOk.filter((o) => !o.healWriteDidClear).length,
    outcomes,
  };
  log(`SUMMARY ${LABEL}: pass=${summary.pass}/${summary.total} fail=${summary.fail} err=${summary.err} ` +
      `medianLockMs=${summary.medianLockMs} medianUnlockMs=${summary.medianUnlockMs} ` +
      `failDmgQuota=${summary.failWithDmgQuotaErr} passDmgQuota=${summary.passWithDmgQuotaErr} (rmClean=${summary.passWithDmgQuotaErrAndRmClean}) ` +
      `dmgOkGenOk=${summary.dmgLocalOkAndGenOkTotal} (rolledBack=${summary.dmgLocalOkAndGenOkRolledBack}, noHeal=${summary.dmgLocalOkAndGenOkDidNotHeal}, lost=${summary.dmgLocalOkAndGenOkLostFirstWrite})`);
  fs.mkdirSync(path.dirname(REPORT_PATH), { recursive: true });
  fs.writeFileSync(REPORT_PATH, JSON.stringify(summary, null, 2));
}

if (MODE === 'control') {
  runControl().catch((e) => { console.error(e); process.exit(1); });
} else {
  runExtensionTrials().catch((e) => { console.error(e); process.exit(1); });
}
