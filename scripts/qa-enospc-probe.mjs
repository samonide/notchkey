/**
 * Forensic Chrome/Firefox post-ENOSPC persistence & data-loss probe.
 * Made-up accounts only. Never publishes profile files or secret values.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import esbuild from 'esbuild';
import { launchBrowserSession } from './qa/browser.mjs';
import { FaultProxy } from './qa/fault-proxy.mjs';
import { KDF, adminUser, changeMasterPassword, waitForServer } from './qa/seed.mjs';

const ROOT = process.cwd();
const args = process.argv.slice(2);
const arg = (k, d) => {
  const i = args.indexOf(k);
  return i >= 0 && args[i + 1] ? args[i + 1] : d;
};
const MODE = arg('--mode', 'chrome-pr11');
const LABEL = process.env.PROBE_LABEL || MODE;
const VW_URL = (process.env.VAULTWARDEN_URL || 'http://127.0.0.1:18080').replace(/\/+$/, '');
const SMALL_DISK = process.env.SMALL_DISK || '';
const REPORT_PATH = arg('--report', '');
const PROXY_PORT = 19181;
const IS_FIREFOX = MODE.startsWith('firefox');
const DISABLED_TEXT = 'This account is disabled. Contact whoever runs your server.';
const KNOWN_KEYS = ['account', 'syncCache', 'prefs', 'lockReason', 'epoch', 'signingOut', 'encryptedRefreshToken', '__qaPad', 'qaProbe_', 'qaBigHeal'];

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
  process.stdout.write(`[PROBE ${LABEL}] ${msg}\n`);
}
function expect(cond, msg) {
  if (!cond) throw new Error(msg);
}

// --- Small disk helpers ---
let keepFullTimer = null;
let fillerIdx = 0;
function fillDiskChunk(filePath) {
  const chunk = Buffer.alloc(1024 * 1024, 0x58);
  let fd;
  try {
    fd = fs.openSync(filePath, 'w');
    while (true) { try { fs.writeSync(fd, chunk); } catch { break; } }
    const small = Buffer.alloc(4096, 0x59);
    for (let i = 0; i < 512; i++) { try { fs.writeSync(fd, small); } catch { break; } }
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
function freeSmallDisk() {
  if (keepFullTimer) { clearInterval(keepFullTimer); keepFullTimer = null; }
  if (!SMALL_DISK) return;
  try {
    for (const f of fs.readdirSync(SMALL_DISK)) {
      if (f.startsWith('qa-filler-')) { try { fs.rmSync(path.join(SMALL_DISK, f), { force: true }); } catch {} }
    }
  } catch {}
}
async function fillUntilRefused(page) {
  expect(Boolean(SMALL_DISK), 'SMALL_DISK not set');
  keepFullTimer ??= setInterval(topUpSmallDisk, 10);
  topUpSmallDisk();
  for (let i = 0, refused = 0; i < 400; i++) {
    topUpSmallDisk();
    const ok = await page.eval(
      `(globalThis.browser ?? globalThis.chrome).storage.local.set({ ['__qaPad' + Date.now() + '_' + Math.random()]: 'x'.repeat(700) }).then(() => true, () => false)`,
    ).catch(() => false);
    refused = ok ? 0 : refused + 1;
    if (refused >= 2) return i + 1;
    await sleep(25);
  }
  throw new Error('storage.local.set never refused on SMALL_DISK');
}

// --- Chrome/Firefox stop helpers ---

function makeNotchkeyExtCopy(srcDir) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), `nk-probe-ext-${MODE}-`));
  fs.cpSync(srcDir, tmp, { recursive: true });
  const mPath = path.join(tmp, 'manifest.json');
  const m = JSON.parse(fs.readFileSync(mPath, 'utf8'));
  m.host_permissions = ['http://127.0.0.1/*'];
  fs.writeFileSync(mPath, JSON.stringify(m, null, 2));
  if (IS_FIREFOX) {
    const bgPath = path.join(tmp, 'background.js');
    fs.appendFileSync(
      bgPath,
      "\n;(async()=>{try{const u=browser.runtime.getURL('popup.html');const ts=await browser.tabs.query({});if(!ts.some(t=>t.url===u))await browser.tabs.create({url:u});}catch{}})();\n",
    );
  }
  return tmp;
}
function withTimeout(name, ms, fn) {
  let timer;
  return Promise.race([
    fn().finally(() => clearTimeout(timer)),
    new Promise((_, rej) => { timer = setTimeout(() => rej(new Error(`Timeout (${ms}ms) in ${name}`)), ms); }),
  ]);
}

async function stopChromeClean(session, waitAfterMs = 0) {
  const proc = session.proc;
  const cdp = session.cdp;
  session.proc = null;
  session.cdp = null;
  let method = 'Browser.close';
  try {
    if (cdp) {
      await Promise.race([cdp.send('Browser.close').catch(() => {}), sleep(3000)]);
      cdp.close();
    }
  } catch {}
  if (proc) {
    for (let i = 0; i < 200 && proc.exitCode === null; i++) await sleep(50);
    if (proc.exitCode === null) {
      method = 'Browser.close->SIGKILL';
      try { proc.kill('SIGKILL'); } catch {}
      for (let i = 0; i < 40 && proc.exitCode === null; i++) await sleep(50);
    }
  }
  if (waitAfterMs > 0) await sleep(waitAfterMs);
  else await sleep(300);
  return method;
}
async function stopChromeKill(session) {
  const proc = session.proc;
  const cdp = session.cdp;
  session.proc = null;
  session.cdp = null;
  try { if (cdp) cdp.close(); } catch {}
  if (proc) {
    try { proc.kill('SIGKILL'); } catch {}
    for (let i = 0; i < 60 && proc.exitCode === null; i++) await sleep(50);
  }
  await sleep(300);
  return 'SIGKILL';
}
async function restartSession(session, how = 'clean-0s') {
  if (IS_FIREFOX) {
    await session.restart();
    return 'firefox-restart';
  }
  let used;
  if (how === 'clean-0s') used = await stopChromeClean(session, 0);
  else if (how === 'clean-10s') used = await stopChromeClean(session, 10000);
  else if (how === 'clean-60s') used = await stopChromeClean(session, 60000);
  else if (how === 'sigkill') used = await stopChromeKill(session);
  else {
    await session.restart();
    used = 'session.restart(SIGTERM->SIGKILL)';
  }
  await session.launch();
  return used;
}

// --- LevelDB profile inspection (key names & LOG metadata ONLY, never values) ---
function inspectChromeLevelDb(profileDir, extId) {
  const dir = path.join(profileDir, 'Default', 'Local Extension Settings', extId);
  if (!fs.existsSync(dir)) return { exists: false, files: [], logLines: [], diskKeyHits: {} };
  const files = fs.readdirSync(dir).sort().map((name) => {
    const st = fs.statSync(path.join(dir, name));
    return { name, size: st.size };
  });
  const logLines = [];
  for (const lf of ['LOG.old', 'LOG']) {
    const p = path.join(dir, lf);
    if (!fs.existsSync(p)) continue;
    const raw = fs.readFileSync(p, 'utf8');
    for (const line of raw.split(/\r?\n/)) {
      if (!line.trim()) continue;
      if (/corrupt|error|fail|drop|recover|compact|flush|space|enospc|truncat|level|reuse|manifest|open|write|delete|table|log|warn/i.test(line)) {
        const clean = line.replace(/\/[^\s:]+/g, '<path>').slice(0, 220);
        logLines.push(`${lf}: ${clean}`);
      }
    }
  }
  const diskKeyHits = {};
  for (const f of files) {
    if (!f.name.endsWith('.log') && !f.name.endsWith('.ldb')) continue;
    const buf = fs.readFileSync(path.join(dir, f.name));
    const hits = [];
    for (const k of KNOWN_KEYS) {
      if (buf.includes(Buffer.from(k, 'utf8'))) hits.push(k);
    }
    diskKeyHits[f.name] = hits;
  }
  return { exists: true, files, logLines: logLines.slice(-40), diskKeyHits };
}

// --- Plain MV3 extension (no notchkey code) ---
function makePlainExt() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nk-plain-ext-'));
  fs.writeFileSync(path.join(dir, 'manifest.json'), JSON.stringify({
    manifest_version: 3,
    name: 'Plain Storage Probe',
    version: '1.0.0',
    permissions: ['storage'],
    background: { service_worker: 'background.js' },
    action: { default_popup: 'popup.html' },
  }));
  fs.writeFileSync(path.join(dir, 'background.js'), 'chrome.runtime.onInstalled.addListener(() => {});\n');
  fs.writeFileSync(path.join(dir, 'popup.html'), '<!doctype html><html><body><div id="app">plain storage probe page ready</div></body></html>\n');
  return dir;
}

// --- Crypto & Vaultwarden helpers (for notchkey modes) ---
async function buildCryptoBundle() {
  const outDir = path.join(ROOT, 'out');
  fs.mkdirSync(outDir, { recursive: true });
  const bundlePath = path.join(outDir, `qa-probe-crypto-${MODE}.mjs`);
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
async function createOneAccount(app, { email, password, items = [] }) {
  const kdf = KDF.pbkdf2;
  const mk = await app.deriveMasterKey(password, email, kdf);
  const stretched = await app.stretchMasterKey(mk);
  const masterPasswordHash = await app.hashMasterPassword(mk, password);
  const rawUserKey = app.randomBytes(64);
  const userSymmetricKey = await app.encryptV1(rawUserKey, stretched);
  const kp = await crypto.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-1' }, true, ['encrypt', 'decrypt']);
  const pubSpki = new Uint8Array(await crypto.subtle.exportKey('spki', kp.publicKey));
  const privPkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', kp.privateKey));
  const encryptedPrivateKey = await app.encryptV1(privPkcs8, rawUserKey);
  const ver = await fetchJson(VW_URL + '/identity/accounts/register/send-verification-email', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, name: 'QA Probe', receiveMarketingEmails: false }),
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
      name: 'QA Probe',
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
  for (const item of items) await postCipher(app, tok.accessToken, userKey, item);
  return { email, password, kdf, accessToken: tok.accessToken, userKey };
}
async function postCipher(app, token, userKey, item) {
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
    headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  expect(r.ok, `postCipher failed: ${r.status}`);
}

const getState = (p) => p.eval(`(globalThis.browser ?? globalThis.chrome).runtime.sendMessage({ type: 'getState' })`).catch(() => null);
const getLocalKeys = (p) => p.eval(`(globalThis.browser ?? globalThis.chrome).storage.local.get(null).then(o => Object.keys(o).sort())`).catch(() => ['ERR']);
const getLocalRaw = (p, keys) => p.eval(`(globalThis.browser ?? globalThis.chrome).storage.local.get(${JSON.stringify(keys)})`).catch(() => ({ err: true }));
const getSess = (p, keys) => p.eval(`(globalThis.browser ?? globalThis.chrome).storage.session.get(${JSON.stringify(keys)})`).catch(() => ({}));
const bodyText = (p) => p.eval(`(document.body?.innerText || '').replace(/\\s+/g, ' ').trim()`);

async function connectViaUi(page, serverUrl, acct) {
  await page.waitForSelector('#sf', 15000);
  await page.fill('#srv', serverUrl);
  await page.fill('#em', acct.email);
  await page.fill('#mp', acct.password);
  await page.click('#sf button[type=submit]');
  const ok = await waitUntil(async () => (await getState(page))?.state?.screen === 'unlocked', 45000, 200);
  expect(ok, `connectViaUi failed for ${acct.email}; body="${(await bodyText(page).catch(() => '')).slice(0, 180)}"`);
  await page.waitForSelector('#list', 15000);
}
async function lockViaUi(page) {
  await page.click('.foot [data-act=lock]');
  await page.waitForSelector('#uf', 15000);
}
async function submitUnlock(page, password) {
  await page.wait(`Boolean(document.querySelector('#uf')) && !document.querySelector('#uf button[type=submit]')?.disabled`, 10000);
  await page.fill('#mp', password);
  await page.eval(`(() => {
    window.__pSaw = false;
    window.__pObs?.disconnect?.();
    const obs = new MutationObserver(() => {
      const b = document.querySelector('#uf button[type=submit]');
      if (!b || b.disabled || (b.textContent || '').includes('Unlocking')) window.__pSaw = true;
    });
    obs.observe(document.body, { childList: true, subtree: true, attributes: true });
    window.__pObs = obs;
  })()`);
  await page.click('#uf button[type=submit]');
  await waitUntil(() => page.eval(`Boolean(window.__pSaw || !document.querySelector('#uf'))`), 8000, 40);
  await page.eval(`window.__pObs?.disconnect?.()`);
  await waitUntil(() => page.eval(`!document.querySelector('#uf') || !document.querySelector('#uf button[type=submit]')?.disabled`), 20000, 80);
}

// Wrap Firefox BiDi openPopup helper simply using FirefoxSession from browser.mjs
async function withBrowser(extDir, fn) {
  const profileDir = fs.mkdtempSync(path.join(SMALL_DISK || os.tmpdir(), `nk-probe-${MODE}-`));
  let session = null;
  try {
    const launched = await launchBrowserSession(IS_FIREFOX ? 'firefox' : 'chrome', { extDir, profileDir, headless: true });
    session = launched.session;
    return await fn({ session, popup: launched.popup, profileDir });
  } finally {
    freeSmallDisk();
    try { if (session) await session.stop(); } catch {}
    try { fs.rmSync(profileDir, { recursive: true, force: true }); } catch {}
  }
}

async function runPlainExtMode() {
  const results = [];
  const extDir = makePlainExt();
  const record = async (name, fn, ms = 180000) => {
    log(`START ${name}`);
    try {
      const detail = await withTimeout(name, ms, fn);
      results.push({ name, status: 'OK', detail });
      log(`${name}: ${JSON.stringify(detail)}`);
    } catch (e) {
      results.push({ name, status: 'ERR', error: String(e.message || e) });
      log(`${name} ERROR: ${e.message || e}`);
    } finally {
      freeSmallDisk();
    }
  };
  try {
    await record('plain-p2-remove-and-p5-5restarts', () => withBrowser(extDir, async ({ session, popup, profileDir }) => {
      await popup.eval(`chrome.storage.local.set({ account: { sample: 'a' }, syncCache: { sample: 'b' }, lockReason: { kind: 'disabled', at: 1 } })`);
      await fillUntilRefused(popup);
      freeSmallDisk();
      const stop1 = await restartSession(session, 'clean-0s');
      let p = await session.openFreshPopup();
      const before = await getLocalKeys(p);
      const dbAfterR1 = inspectChromeLevelDb(profileDir, session.extId);
      // Simulate sign-out (remove keys) + write probe
      await p.eval(`chrome.storage.local.remove(['account', 'syncCache', 'lockReason'])`);
      await p.eval(`chrome.storage.local.set({ qaProbe_after: 'yes' })`);
      const afterImmediate = await getLocalKeys(p);
      const stop2 = await restartSession(session, 'clean-0s');
      p = await session.openFreshPopup();
      const afterR2 = await getLocalKeys(p);
      const dbAfterR2 = inspectChromeLevelDb(profileDir, session.extId);
      // 5 consecutive write + restart cycles
      const cycles = [];
      for (let i = 1; i <= 5; i++) {
        const k = `qaProbe_${i}`;
        await p.eval(`chrome.storage.local.set({ ${k}: 'v${i}' })`);
        const imm = (await getLocalRaw(p, [k]))[k] || null;
        await restartSession(session, 'clean-0s');
        p = await session.openFreshPopup();
        const raw = await getLocalRaw(p, [k, 'account', 'syncCache', 'lockReason']);
        cycles.push({ i, imm, survived: raw[k] === `v${i}`, accountBack: Boolean(raw.account), syncCacheBack: Boolean(raw.syncCache), lockReasonBack: Boolean(raw.lockReason) });
      }
      return { stop1, stop2, beforeCount: before.length, afterImmediateRemoved: !afterImmediate.includes('account'), afterR2AccountBack: afterR2.includes('account'), afterR2SyncCacheBack: afterR2.includes('syncCache'), afterR2LockReasonBack: afterR2.includes('lockReason'), afterR2ProbeSurvived: afterR2.includes('qaProbe_after'), cycles, dbAfterR1, dbAfterR2 };
    }));
  } finally {
    fs.rmSync(extDir, { recursive: true, force: true });
  }
  return results;
}

async function main() {
  const results = [];
  if (MODE === 'chrome-plain-ext') {
    const r = await runPlainExtMode();
    if (REPORT_PATH) { fs.mkdirSync(path.dirname(REPORT_PATH), { recursive: true }); fs.writeFileSync(REPORT_PATH, JSON.stringify({ mode: MODE, results: r }, null, 2)); }
    process.exit(0);
  }

  await waitForServer(VW_URL, 60000);
  const proxy = new FaultProxy({ listenPort: PROXY_PORT, targetBase: VW_URL });
  await proxy.start();
  const app = await buildCryptoBundle();
  const extDir = makeNotchkeyExtCopy(path.join(ROOT, 'dist', IS_FIREFOX ? 'firefox' : 'chrome'));
  const tag = `${MODE}.${Date.now().toString(36)}`;
  const mkAcct = (n) => createOneAccount(app, {
    email: `qa.probe.${n}.${tag}@example.test`,
    password: `QaProbe-${n}-Pw-2026!`,
    items: [{ name: `ProbeItem ${n} One`, username: `u.${n}@example.test`, password: `Ip-${n}!`, uri: `https://p-${n}.example.test` }],
  });
  const record = async (name, fn, ms = 180000) => {
    log(`START ${name}`);
    try {
      const detail = await withTimeout(name, ms, fn);
      results.push({ name, status: 'OK', detail });
      log(`${name}: ${JSON.stringify(detail)}`);
    } catch (e) {
      results.push({ name, status: 'ERR', error: String(e.message || e) });
      log(`${name} ERROR: ${e.message || e}`);
    } finally {
      proxy.reset();
      freeSmallDisk();
    }
  };

  try {
    // --- Probe 1: stop modes (Chrome) ---
    if (!IS_FIREFOX && process.env.ONLY_RESET !== '1') {
      const stopModes = MODE === 'chrome-pr11' ? ['clean-0s', 'clean-10s', 'clean-60s', 'sigkill'] : ['clean-0s', 'sigkill'];
      for (const sm of stopModes) {
        const acct = await mkAcct(`p1_${sm.replace(/[^a-z0-9]/g, '')}`);
        await record(`p1-${sm}`, () => withBrowser(extDir, async ({ session, popup, profileDir }) => {
          await connectViaUi(popup, proxy.url, acct);
          await fillUntilRefused(popup);
          freeSmallDisk();
          await restartSession(session, sm);
          let p = await session.openFreshPopup();
          await p.eval(`(globalThis.browser ?? globalThis.chrome).storage.local.set({ qaProbe_after: 'ok' })`);
          const imm = (await getLocalRaw(p, ['qaProbe_after'])).qaProbe_after || null;
          const used = await restartSession(session, sm);
          p = await session.openFreshPopup();
          const survived = (await getLocalRaw(p, ['qaProbe_after'])).qaProbe_after === 'ok';
          const db = inspectChromeLevelDb(profileDir, session.extId);
          return { mode: sm, used, imm, survived, files: db.files, logTail: db.logLines.slice(-8) };
        }), sm === 'clean-60s' ? 240000 : 120000);
      }
    }

    // --- Probe 2: Sign out, Reset, Use another account ---
    const p2Actions = process.env.ONLY_RESET === '1' ? ['reset'] : ['signout', 'reset', 'switch-account'];
    for (const act of p2Actions) {
      const acct = await mkAcct(`p2_${act.replace(/[^a-z0-9]/g, '')}`);
      await record(`p2-${act}`, () => withBrowser(extDir, async ({ session, popup, profileDir }) => {
        await connectViaUi(popup, proxy.url, acct);
        if (act === 'switch-account') await lockViaUi(popup);
        await fillUntilRefused(popup);
        freeSmallDisk();
        await restartSession(session, 'clean-0s');
        let p = await session.openFreshPopup();
        await p.wait(`Boolean(document.querySelector('#uf') || document.querySelector('#list'))`, 15000);
        if (act === 'signout') {
          if (await p.eval(`Boolean(document.querySelector('#uf'))`)) await submitUnlock(p, acct.password);
          await p.waitForSelector('.foot [data-act=settings]', 10000);
          await p.click('.foot [data-act=settings]');
          await p.waitForSelector('[data-act=signOut]', 10000);
          await p.click('[data-act=signOut]');
        } else if (act === 'reset') {
          if (MODE === 'chrome-main') {
            // main 1223dfe had no resetLocal handler; clear via extension storage directly like the old Reset button.
            await p.eval(`(globalThis.browser ?? globalThis.chrome).storage.local.clear()`);
            await p.eval(`location.reload()`);
          } else {
            await p.eval(`(globalThis.browser ?? globalThis.chrome).runtime.sendMessage({ type: 'resetLocal' })`);
            await p.eval(`location.reload()`);
          }
        } else {
          if (!(await p.eval(`Boolean(document.querySelector('#uf'))`))) await lockViaUi(p);
          await p.waitForSelector('[data-act=switchAccount]', 10000);
          await p.click('[data-act=switchAccount]');
        }
        await p.waitForSelector('#sf', 15000);
        const immKeys = await getLocalKeys(p);
        const immHas = ['account', 'syncCache', 'lockReason'].filter((k) => immKeys.includes(k));
        await restartSession(session, 'clean-0s');
        p = await session.openFreshPopup();
        await p.wait(`Boolean(document.querySelector('#sf') || document.querySelector('#uf') || document.querySelector('#list'))`, 15000);
        const st = (await getState(p))?.state;
        const r2Raw = await getLocalRaw(p, ['account', 'syncCache', 'lockReason', 'signingOut']);
        const backKeys = Object.keys(r2Raw || {});
        const hasRefreshTokenField = Boolean(r2Raw?.account && r2Raw.account.encryptedRefreshToken);
        const db = IS_FIREFOX ? null : inspectChromeLevelDb(profileDir, session.extId);
        return {
          action: act,
          immHas,
          afterR2Screen: st?.screen,
          backKeys,
          accountCameBack: Boolean(r2Raw?.account),
          hasRefreshTokenField,
          syncCacheCameBack: Boolean(r2Raw?.syncCache),
          lockReasonCameBack: r2Raw?.lockReason || null,
          diskKeyHits: db ? db.diskKeyHits : null,
          logTail: db ? db.logLines.slice(-8) : null,
        };
      }));
    }

    // --- Probe 5: 5 consecutive write + restart cycles ---
    if (process.env.ONLY_RESET !== '1') {
    const acctP5 = await mkAcct('p5');
    await record('p5-five-restarts', () => withBrowser(extDir, async ({ session, popup, profileDir }) => {
      await connectViaUi(popup, proxy.url, acctP5);
      await fillUntilRefused(popup);
      freeSmallDisk();
      await restartSession(session, 'clean-0s');
      let p = await session.openFreshPopup();
      const cycles = [];
      for (let i = 1; i <= 5; i++) {
        const k = `qaProbe_${i}`;
        await p.eval(`(globalThis.browser ?? globalThis.chrome).storage.local.set({ ${k}: 'v${i}' })`);
        const imm = (await getLocalRaw(p, [k]))[k] || null;
        await restartSession(session, 'clean-0s');
        p = await session.openFreshPopup();
        const all = await getLocalRaw(p, ['qaProbe_1', 'qaProbe_2', 'qaProbe_3', 'qaProbe_4', 'qaProbe_5']);
        cycles.push({ i, imm, survived: Object.keys(all).sort() });
      }
      const db = IS_FIREFOX ? null : inspectChromeLevelDb(profileDir, session.extId);
      return { cycles, files: db?.files || null, logTail: db?.logLines.slice(-10) || null };
    }));

    }
    // --- PR 11 Chrome-only probes: 3, 4, 6 ---
    if (MODE === 'chrome-pr11' && process.env.ONLY_RESET !== '1') {
      // Probe 3: server really says disabled -> R2 -> try offline unlock!
      const acctP3 = await mkAcct('p3');
      await record('p3-really-disabled-offline', () => withBrowser(extDir, async ({ session, popup }) => {
        await connectViaUi(popup, proxy.url, acctP3);
        await fillUntilRefused(popup);
        freeSmallDisk();
        await restartSession(session, 'clean-0s');
        let p = await session.openFreshPopup();
        await p.waitForSelector('#uf', 15000);
        await adminUser(VW_URL, acctP3.email, 'disable');
        await submitUnlock(p, acctP3.password);
        const beforeR2 = (await getState(p))?.state?.lockReason || null;
        const sawDis = (await bodyText(p)).includes(DISABLED_TEXT);
        await restartSession(session, 'clean-0s');
        p = await session.openFreshPopup();
        await p.waitForSelector('#uf', 15000);
        const afterR2Reason = (await getState(p))?.state?.lockReason || null;
        proxy.setConfig({ offline: true });
        await submitUnlock(p, acctP3.password);
        const afterOfflineSt = (await getState(p))?.state;
        const keyLeaked = Boolean((await getSess(p, ['userKeyB64'])).userKeyB64);
        return { sawDis, beforeR2, afterR2Reason, afterOfflineScreen: afterOfflineSt?.screen, openedOffline: afterOfflineSt?.screen === 'unlocked', keyLeaked };
      }));

      // Probe 4a: sync with a new login
      const acctP4a = await mkAcct('p4a');
      await record('p4a-sync-new-login', () => withBrowser(extDir, async ({ session, popup }) => {
        await connectViaUi(popup, proxy.url, acctP4a);
        await fillUntilRefused(popup);
        freeSmallDisk();
        await restartSession(session, 'clean-0s');
        let p = await session.openFreshPopup();
        await p.waitForSelector('#uf', 15000);
        await postCipher(app, acctP4a.accessToken, acctP4a.userKey, {
          name: 'NewLoginAfterENOSPC', username: 'new@example.test', password: 'NewItemPw!', uri: 'https://new.example.test',
        });
        await submitUnlock(p, acctP4a.password);
        await waitUntil(async () => (await p.eval(`document.querySelectorAll('#list .row').length`)) === 2, 15000, 150);
        const beforeR2Count = await p.eval(`document.querySelectorAll('#list .row').length`);
        const beforeR2HasNew = (await bodyText(p)).includes('NewLoginAfterENOSPC');
        await restartSession(session, 'clean-0s');
        p = await session.openFreshPopup();
        await p.waitForSelector('#uf', 15000);
        proxy.setConfig({ offline: true });
        await submitUnlock(p, acctP4a.password);
        await waitUntil(async () => (await getState(p))?.state?.screen === 'unlocked', 15000, 150);
        const afterR2Count = await p.eval(`document.querySelectorAll('#list .row').length`);
        const afterR2HasNew = (await bodyText(p)).includes('NewLoginAfterENOSPC');
        return { beforeR2Count, beforeR2HasNew, afterR2Count, afterR2HasNew, oldDataReturned: beforeR2HasNew && !afterR2HasNew };
      }));

      // Probe 4b: password changed on server
      const acctP4b = await mkAcct('p4b');
      await record('p4b-password-changed', () => withBrowser(extDir, async ({ session, popup }) => {
        await connectViaUi(popup, proxy.url, acctP4b);
        await fillUntilRefused(popup);
        freeSmallDisk();
        await restartSession(session, 'clean-0s');
        let p = await session.openFreshPopup();
        await p.waitForSelector('#uf', 15000);
        const newPw = 'QaProbe-NewChanged-2026!';
        await changeMasterPassword(app, VW_URL, acctP4b, newPw);
        await submitUnlock(p, newPw);
        const openedWithNew = await waitUntil(async () => (await getState(p))?.state?.screen === 'unlocked', 20000, 150);
        await restartSession(session, 'clean-0s');
        p = await session.openFreshPopup();
        await p.waitForSelector('#uf', 15000);
        proxy.setConfig({ offline: true });
        await submitUnlock(p, acctP4b.password);
        const oldPwOpenedOffline = (await getState(p))?.state?.screen === 'unlocked';
        if (oldPwOpenedOffline) await lockViaUi(p);
        await submitUnlock(p, newPw);
        const newPwOpenedOffline = (await getState(p))?.state?.screen === 'unlocked';
        return { openedWithNew, oldPwOpenedOffline, newPwOpenedOffline };
      }));

      // Probe 6a: heal via storage.local.clear() + rewrite
      const acctP6a = await mkAcct('p6a');
      await record('p6a-heal-clear-rewrite', () => withBrowser(extDir, async ({ session, popup, profileDir }) => {
        await connectViaUi(popup, proxy.url, acctP6a);
        await fillUntilRefused(popup);
        freeSmallDisk();
        await restartSession(session, 'clean-0s');
        let p = await session.openFreshPopup();
        await p.eval(`(async () => {
          const api = globalThis.browser ?? globalThis.chrome;
          const all = await api.storage.local.get(null);
          await api.storage.local.clear();
          await api.storage.local.set({ ...all, qaProbe_afterClear: 'healed' });
        })()`);
        await restartSession(session, 'clean-0s');
        p = await session.openFreshPopup();
        const r2 = (await getLocalRaw(p, ['qaProbe_afterClear'])).qaProbe_afterClear === 'healed';
        await p.eval(`(globalThis.browser ?? globalThis.chrome).storage.local.set({ qaProbe_afterClear2: 'healed2' })`);
        await restartSession(session, 'clean-0s');
        p = await session.openFreshPopup();
        const r3 = (await getLocalRaw(p, ['qaProbe_afterClear2'])).qaProbe_afterClear2 === 'healed2';
        const db = inspectChromeLevelDb(profileDir, session.extId);
        return { r2Survived: r2, r3Survived: r3, logTail: db.logLines.slice(-8) };
      }));

      // Probe 6b: heal via >4 MB write
      const acctP6b = await mkAcct('p6b');
      await record('p6b-heal-4mb-write', () => withBrowser(extDir, async ({ session, popup, profileDir }) => {
        await connectViaUi(popup, proxy.url, acctP6b);
        await fillUntilRefused(popup);
        freeSmallDisk();
        await restartSession(session, 'clean-0s');
        let p = await session.openFreshPopup();
        await p.eval(`(globalThis.browser ?? globalThis.chrome).storage.local.set({ qaBigHeal: 'Z'.repeat(4500000), qaProbe_after4mb: 'healed' })`);
        await restartSession(session, 'clean-0s');
        p = await session.openFreshPopup();
        const r2Raw = await getLocalRaw(p, ['qaProbe_after4mb']);
        const r2 = r2Raw.qaProbe_after4mb === 'healed';
        await p.eval(`(globalThis.browser ?? globalThis.chrome).storage.local.set({ qaProbe_after4mb2: 'healed2' })`);
        await restartSession(session, 'clean-0s');
        p = await session.openFreshPopup();
        const r3 = (await getLocalRaw(p, ['qaProbe_after4mb2'])).qaProbe_after4mb2 === 'healed2';
        const db = inspectChromeLevelDb(profileDir, session.extId);
        return { r2Survived: r2, r3Survived: r3, files: db.files, logTail: db.logLines.slice(-8) };
      }));
    }
  } finally {
    await proxy.stop().catch(() => {});
    try { fs.rmSync(extDir, { recursive: true, force: true }); } catch {}
  }

  if (REPORT_PATH) {
    fs.mkdirSync(path.dirname(REPORT_PATH), { recursive: true });
    fs.writeFileSync(REPORT_PATH, JSON.stringify({ mode: MODE, label: LABEL, results }, null, 2));
  }
  process.exit(0);
}

main().catch((err) => {
  process.stderr.write(`FATAL: ${err.stack || err}\n`);
  process.exit(1);
});
