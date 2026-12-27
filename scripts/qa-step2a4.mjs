/**
 * Independent QA suite for notchkey PR 12 (Chrome post-ENOSPC OPFS storage recovery).
 * Covers items 1-9 in both Chrome and Firefox (Firefox: OPFS-absent regression checks).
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
const GROUP = arg('--group', 'loss-table');
const BROWSER = arg('--browser', 'chrome');
const LABEL = process.env.QA_LABEL || '5253dd9';
const VW_URL = (process.env.VAULTWARDEN_URL || 'http://127.0.0.1:18080').replace(/\/+$/, '');
const SMALL_DISK = process.env.SMALL_DISK || '';
const BASE_DIST = process.env.BASE_DIST || '';
const REPORT_PATH = arg('--report', '');
const PROXY_PORT = 19281;
const IS_FF = BROWSER === 'firefox';
const DISABLED_TEXT = 'This account is disabled. Contact whoever runs your server.';
const OPFS_FILES = ['nk-clean', 'nk-gen', 'nk-backup.tmp', 'nk-backup.json'];

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function waitUntil(fn, timeoutMs = 15000, stepMs = 100) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    try { if (await fn()) return true; } catch {}
    await sleep(stepMs);
  }
  return false;
}
function expect(cond, msg) {
  if (!cond) throw new Error(msg);
}
function withTimeout(name, ms, fn) {
  let t;
  return Promise.race([
    fn().finally(() => clearTimeout(t)),
    new Promise((_, rej) => { t = setTimeout(() => rej(new Error(`Timeout (${ms}ms) in ${name}`)), ms); }),
  ]);
}
function log(msg) {
  process.stdout.write(`[QA2A4 ${BROWSER}/${LABEL}] ${msg}\n`);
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
function fillDiskLeavingBytes(leaveBytes) {
  freeSmallDisk();
  expect(Boolean(SMALL_DISK), 'SMALL_DISK not set');
  const st = fs.statfsSync(SMALL_DISK);
  const avail = Number(st.bavail) * Number(st.bsize);
  const target = Math.max(0, avail - leaveBytes);
  const fp = path.join(SMALL_DISK, `qa-filler-leave-${fillerIdx++}`);
  const fd = fs.openSync(fp, 'w');
  try {
    const chunk = Buffer.alloc(1024 * 1024, 0x5a);
    let left = target;
    while (left > 0) {
      const n = Math.min(left, chunk.length);
      fs.writeSync(fd, n === chunk.length ? chunk : chunk.subarray(0, n));
      left -= n;
    }
  } finally {
    fs.closeSync(fd);
  }
  const after = fs.statfsSync(SMALL_DISK);
  return { availBefore: avail, written: target, availAfter: Number(after.bavail) * Number(after.bsize) };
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

// --- Extension copy & OPFS fault injection ---
function makeExtCopy(srcDir, { opfsMode = null } = {}) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), `nk-qa2a4-${BROWSER}-`));
  fs.cpSync(srcDir, tmp, { recursive: true });
  const mPath = path.join(tmp, 'manifest.json');
  const m = JSON.parse(fs.readFileSync(mPath, 'utf8'));
  m.host_permissions = ['http://127.0.0.1/*'];
  fs.writeFileSync(mPath, JSON.stringify(m, null, 2));
  if (IS_FF) {
    fs.appendFileSync(
      path.join(tmp, 'background.js'),
      "\n;(async()=>{try{const u=browser.runtime.getURL('popup.html');const ts=await browser.tabs.query({});if(!ts.some(t=>t.url===u))await browser.tabs.create({url:u});}catch{}})();\n",
    );
  }
  if (opfsMode === 'refuse') {
    const bg = path.join(tmp, 'background.js');
    const patch = `if (globalThis.navigator?.storage) { Object.defineProperty(globalThis.navigator.storage, 'getDirectory', { configurable: true, value: () => Promise.reject(new DOMException('Injected OPFS refusal', 'SecurityError')) }); }\n`;
    fs.writeFileSync(bg, patch + fs.readFileSync(bg, 'utf8'));
  } else if (opfsMode === 'hang') {
    const bg = path.join(tmp, 'background.js');
    const patch = `if (globalThis.navigator?.storage) { Object.defineProperty(globalThis.navigator.storage, 'getDirectory', { configurable: true, value: () => new Promise(() => {}) }); }\n`;
    fs.writeFileSync(bg, patch + fs.readFileSync(bg, 'utf8'));
  } else if (opfsMode === 'refuse-backup-remove') {
    const bg = path.join(tmp, 'background.js');
    const patch = `(() => {
  const orig = globalThis.navigator?.storage?.getDirectory?.bind(globalThis.navigator.storage);
  if (!orig) return;
  Object.defineProperty(globalThis.navigator.storage, 'getDirectory', {
    configurable: true,
    value: async () => {
      const root = await orig();
      const origRemove = root.removeEntry.bind(root);
      root.removeEntry = async (name, opts) => {
        if (name === 'nk-backup.json' || name === 'nk-backup.tmp') {
          throw new DOMException('Injected backup delete failure', 'NoModificationAllowedError');
        }
        return origRemove(name, opts);
      };
      return root;
    },
  });
})();\n`;
    fs.writeFileSync(bg, patch + fs.readFileSync(bg, 'utf8'));
  }
  return tmp;
}

// --- Stop / Restart helpers ---
async function stopClean(session) {
  if (IS_FF) { await session.stop(); await sleep(300); return; }
  const proc = session.proc, cdp = session.cdp;
  session.proc = null; session.cdp = null;
  if (cdp) {
    await Promise.race([cdp.send('Browser.close').catch(() => {}), sleep(3000)]);
    try { cdp.close(); } catch {}
  }
  if (proc) {
    for (let i = 0; i < 160 && proc.exitCode === null; i++) await sleep(50);
    if (proc.exitCode === null) {
      try { proc.kill('SIGKILL'); } catch {}
      for (let i = 0; i < 40 && proc.exitCode === null; i++) await sleep(50);
    }
  }
  await sleep(250);
}
async function stopKill(session) {
  if (IS_FF) { await session.stop(); await sleep(200); return; }
  const proc = session.proc, cdp = session.cdp;
  session.proc = null; session.cdp = null;
  try { if (cdp) cdp.close(); } catch {}
  if (proc) {
    try { proc.kill('SIGKILL'); } catch {}
    for (let i = 0; i < 60 && proc.exitCode === null; i++) await sleep(50);
  }
  await sleep(200);
}
async function restartClean(session) {
  await stopClean(session);
  await session.launch();
  return IS_FF ? session.popup : await session.openPopup();
}
async function restartKill(session) {
  await stopKill(session);
  await session.launch();
  return IS_FF ? session.popup : await session.openPopup();
}

// --- OPFS inspection (via extension popup page) ---
async function listOpfs(page) {
  return await page.eval(`(async () => {
    if (!navigator.storage?.getDirectory) return { supported: false, files: {} };
    try {
      const root = await navigator.storage.getDirectory();
      const files = {};
      for await (const [name, handle] of root.entries()) {
        if (handle.kind === 'file') {
          const f = await handle.getFile();
          files[name] = { size: f.size };
        }
      }
      return { supported: true, files };
    } catch (e) {
      return { supported: true, err: String(e), files: {} };
    }
  })()`).catch((e) => ({ err: String(e), files: {} }));
}
async function readOpfsTexts(page) {
  return await page.eval(`(async () => {
    const out = {};
    const root = await navigator.storage.getDirectory();
    for await (const [name, handle] of root.entries()) {
      if (handle.kind === 'file') {
        const f = await handle.getFile();
        out[name] = await f.text();
      }
    }
    return out;
  })()`);
}

// --- Crypto & Vaultwarden helpers ---
async function buildCryptoBundle() {
  const outDir = path.join(ROOT, 'out');
  fs.mkdirSync(outDir, { recursive: true });
  const bundlePath = path.join(outDir, `qa2a4-crypto-${BROWSER}-${GROUP}.mjs`);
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
    body: JSON.stringify({ email, name: 'QA 2a4', receiveMarketingEmails: false }),
  });
  expect(ver.ok, `send-verification-email failed: ${ver.status}`);
  let tokStr = ver.text.replace(/^"|"$/g, '');
  if (ver.json && typeof ver.json === 'string') tokStr = ver.json;
  else if (ver.json && typeof ver.json.token === 'string') tokStr = ver.json.token;
  const reg = await fetchJson(VW_URL + '/identity/accounts/register/finish', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email, name: 'QA 2a4', masterPasswordHash, masterPasswordHint: null,
      emailVerificationToken: tokStr,
      kdf: kdf.kdf, kdfIterations: kdf.iterations, kdfMemory: null, kdfParallelism: null,
      userSymmetricKey,
      userAsymmetricKeys: { publicKey: app.bytesToBase64(pubSpki), encryptedPrivateKey },
    }),
  });
  expect(reg.ok, `register/finish failed: ${reg.status}`);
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
  expect(ok, `connectViaUi failed for ${acct.email}`);
  await page.waitForSelector('#list', 15000);
}
async function lockViaUi(page) {
  await page.click('.foot [data-act=lock]');
  await page.waitForSelector('#uf', 15000);
}
async function submitUnlock(page, password, timeoutMs = 25000) {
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
  await waitUntil(() => page.eval(`!document.querySelector('#uf') || !document.querySelector('#uf button[type=submit]')?.disabled`), timeoutMs, 80);
}

// Grow the connected vault's encrypted syncCache to ~12.2 MB using real encrypted cipher clones.
async function growVaultTo12Mb(page) {
  const res = await page.eval(`(async () => {
    const api = globalThis.browser ?? globalThis.chrome;
    const { syncCache } = await api.storage.local.get(['syncCache']);
    if (!syncCache || !Array.isArray(syncCache.ciphers) || !syncCache.ciphers.length) return { ok: false, size: 0 };
    const base = syncCache.ciphers[0];
    const unit = JSON.stringify(base).length + 20;
    const need = Math.max(1, Math.ceil((13200000 - JSON.stringify(syncCache).length) / unit));
    const cloned = [...syncCache.ciphers];
    for (let i = 0; i < need; i++) {
      cloned.push({ ...base, id: 'pad-' + i });
    }
    const next = { syncedAt: syncCache.syncedAt, ciphers: cloned };
    await api.storage.local.set({ syncCache: next });
    return { ok: true, count: cloned.length, size: JSON.stringify(next).length };
  })()`);
  expect(res.ok && res.size >= 12000000, `growVaultTo12Mb failed: ${JSON.stringify(res)}`);
  return res;
}



function replaceExtInPlace(extDir, srcDir, { opfsMode = null } = {}) {
  for (const name of fs.readdirSync(extDir)) {
    fs.rmSync(path.join(extDir, name), { recursive: true, force: true });
  }
  fs.cpSync(srcDir, extDir, { recursive: true });
  const mPath = path.join(extDir, 'manifest.json');
  const m = JSON.parse(fs.readFileSync(mPath, 'utf8'));
  m.host_permissions = ['http://127.0.0.1/*'];
  fs.writeFileSync(mPath, JSON.stringify(m, null, 2));
  if (opfsMode === 'refuse') {
    const bg = path.join(extDir, 'background.js');
    fs.writeFileSync(bg, `if (globalThis.navigator?.storage) { Object.defineProperty(globalThis.navigator.storage, 'getDirectory', { configurable: true, value: () => Promise.reject(new DOMException('Injected OPFS refusal', 'SecurityError')) }); }\n` + fs.readFileSync(bg, 'utf8'));
  } else if (opfsMode === 'hang') {
    const bg = path.join(extDir, 'background.js');
    fs.writeFileSync(bg, `if (globalThis.navigator?.storage) { Object.defineProperty(globalThis.navigator.storage, 'getDirectory', { configurable: true, value: () => new Promise(() => {}) }); }\n` + fs.readFileSync(bg, 'utf8'));
  }
}

async function triggerNotchkeySeenDamage(page, acct) {
  await fillUntilRefused(page);
  const res = await page.eval(`(async () => {
    const api = globalThis.browser ?? globalThis.chrome;
    const themeRes = await api.runtime.sendMessage({ type: 'setTheme', theme: 'dark' }).catch((e) => ({ err: String(e) }));
    const root = await navigator.storage.getDirectory().catch(() => null);
    let cleanExists = null;
    if (root) {
      cleanExists = await root.getFileHandle('nk-clean').then(() => true, () => false);
    }
    return { themeResOk: themeRes?.ok, themeErr: themeRes?.error || null, cleanExists };
  })()`);
  return res;
}

async function openExtraChromePage(session) {
  const cdp = session.cdp;
  const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
  const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
  await cdp.send('Page.enable', {}, sessionId);
  await cdp.send('Runtime.enable', {}, sessionId);
  const loaded = cdp.waitForEvent('Page.loadEventFired', sessionId, 15000);
  await cdp.send('Page.navigate', { url: `chrome-extension://${session.extId}/popup.html` }, sessionId);
  await loaded;
  return {
    eval: async (expr) => {
      const r = await cdp.send('Runtime.evaluate', { expression: expr, awaitPromise: true, returnByValue: true }, sessionId);
      if (r.exceptionDetails) throw new Error(r.exceptionDetails.text || 'eval error');
      return r.result?.value;
    },
    close: () => cdp.send('Target.closeTarget', { targetId }).catch(() => {}),
  };
}

async function run() {
  await waitForServer(VW_URL, 60000);
  const proxy = new FaultProxy({ listenPort: PROXY_PORT, targetBase: VW_URL });
  await proxy.start();
  const app = await buildCryptoBundle();
  const distDir = path.join(ROOT, 'dist', BROWSER);
  const tag = `${BROWSER}.${GROUP}.${Date.now().toString(36)}`;
  const mkAcct = (n) => createOneAccount(app, {
    email: `qa.2a4.${n}.${tag}@example.test`,
    password: `Qa2a4-${n}-Pw-2026!`,
    items: [{ name: `Item2a4 ${n} One`, username: `u.${n}@example.test`, password: `Ip-${n}!`, uri: `https://i-${n}.example.test` }],
  });

  const checks = [];
  const check = async (id, fn, ms = 180000) => {
    const t0 = Date.now();
    log(`[START] ${id}`);
    try {
      const detail = await withTimeout(id, ms, fn);
      const elapsed = Date.now() - t0;
      checks.push({ id, status: 'PASS', ms: elapsed, detail });
      log(`[PASS] ${id} (${elapsed}ms) ${typeof detail === 'string' ? detail : JSON.stringify(detail)}`);
    } catch (e) {
      const elapsed = Date.now() - t0;
      const err = String(e.message || e);
      checks.push({ id, status: 'FAIL', ms: elapsed, detail: err });
      log(`[FAIL] ${id} (${elapsed}ms) ${err}`);
    } finally {
      proxy.reset();
      freeSmallDisk();
    }
  };

  const withFresh = async (fn, { useSmallDisk = true, opfsMode = null, extSrc = distDir } = {}) => {
    const extDir = makeExtCopy(extSrc, { opfsMode });
    const profileDir = fs.mkdtempSync(path.join(useSmallDisk && SMALL_DISK ? SMALL_DISK : os.tmpdir(), `nk-2a4-${BROWSER}-`));
    let session = null;
    try {
      const launched = await launchBrowserSession(BROWSER, { extDir, profileDir, headless: true });
      session = launched.session;
      return await fn({ session, popup: launched.popup, profileDir, extDir });
    } finally {
      freeSmallDisk();
      try { if (session) await session.stop(); } catch {}
      try { fs.rmSync(profileDir, { recursive: true, force: true }); } catch {}
      try { fs.rmSync(extDir, { recursive: true, force: true }); } catch {}
    }
  };

  try {
    // -----------------------------------------------------------------------
    // GROUP: loss-table (Item 1)
    // -----------------------------------------------------------------------
    if (GROUP === 'loss-table') {
      for (const act of ['signout', 'switch-account', 'reset']) {
        const acct = await mkAcct(`lt_${act.replace('-', '')}`);
        await check(`item1-${act}`, () => withFresh(async ({ session, popup }) => {
          await connectViaUi(popup, proxy.url, acct);
          if (act === 'switch-account') await lockViaUi(popup);
          await fillUntilRefused(popup);
          freeSmallDisk();
          let p = await restartClean(session);
          await p.wait(`Boolean(document.querySelector('#uf') || document.querySelector('#list'))`, 15000);
          if (act === 'signout') {
            if (await p.eval(`Boolean(document.querySelector('#uf'))`)) await submitUnlock(p, acct.password);
            await p.click('.foot [data-act=settings]');
            await p.waitForSelector('[data-act=signOut]', 10000);
            await p.click('[data-act=signOut]');
          } else if (act === 'switch-account') {
            if (!(await p.eval(`Boolean(document.querySelector('#uf'))`))) await lockViaUi(p);
            await p.waitForSelector('[data-act=switchAccount]', 10000);
            await p.click('[data-act=switchAccount]');
          } else {
            await p.eval(`(globalThis.browser ?? globalThis.chrome).runtime.sendMessage({ type: 'resetLocal' })`);
            await p.eval(`location.reload()`);
          }
          await p.waitForSelector('#sf', 15000);
          p = await restartClean(session);
          await p.waitForSelector('#sf', 15000);
          const keys = await getLocalKeys(p);
          const opfs = await listOpfs(p);
          const leaked = ['account', 'syncCache', 'lockReason', 'signingOut'].filter((k) => keys.includes(k));
          const backupLeft = Object.keys(opfs.files || {}).filter((f) => f.includes('backup'));
          expect(leaked.length === 0, `OLD ACCOUNT RETURNED after ${act}! keys=${JSON.stringify(leaked)}`);
          expect(backupLeft.length === 0, `OPFS backup leftover after ${act}: ${JSON.stringify(backupLeft)}`);
          return `Clean after R2: screen=setup, localKeys=${JSON.stringify(keys)}, opfs=${JSON.stringify(Object.keys(opfs.files || {}))}`;
        }));
      }

      for (const dmgMode of ['notchkey-seen', 'external-only']) {
        const doDmg = async (popup, acct) => dmgMode === 'notchkey-seen' ? await triggerNotchkeySeenDamage(popup, acct) : { external: await fillUntilRefused(popup) };
        const tag = dmgMode === 'notchkey-seen' ? 'nk' : 'ext';

        const acctDis = await mkAcct(`lt_dis_${tag}`);
        await check(`item1-really-disabled-${tag}`, () => withFresh(async ({ session, popup }) => {
          await connectViaUi(popup, proxy.url, acctDis);
          const dmg = await doDmg(popup, acctDis);
          freeSmallDisk();
          let p = await restartClean(session);
          await p.waitForSelector('#uf', 15000);
          await adminUser(VW_URL, acctDis.email, 'disable');
          await submitUnlock(p, acctDis.password);
          expect((await bodyText(p)).includes(DISABLED_TEXT), 'Did not hit disabled state after R1');
          p = await restartClean(session);
          await p.waitForSelector('#uf', 15000);
          proxy.setConfig({ offline: true });
          await submitUnlock(p, acctDis.password);
          const st = (await getState(p))?.state;
          const keyLeaked = Boolean((await getSess(p, ['userKeyB64'])).userKeyB64);
          expect(st?.screen === 'locked' && st?.lockReason?.kind === 'disabled' && !keyLeaked, `Disabled vault opened or lost reason after R2! dmg=${JSON.stringify(dmg)} st=${JSON.stringify(st?.lockReason)} keyLeaked=${keyLeaked}`);
          return `Stayed shut offline after R2 (dmg=${JSON.stringify(dmg)}, kind=${st.lockReason.kind})`;
        }));

        const acctNew = await mkAcct(`lt_new_${tag}`);
        await check(`item1-new-login-and-five-restarts-${tag}`, () => withFresh(async ({ session, popup }) => {
          await connectViaUi(popup, proxy.url, acctNew);
          const dmg = await doDmg(popup, acctNew);
          freeSmallDisk();
          let p = await restartClean(session);
          await p.waitForSelector('#uf', 15000);
          await postCipher(app, acctNew.accessToken, acctNew.userKey, {
            name: 'NewLoginPR12', username: 'new@example.test', password: 'Pw!', uri: 'https://new.example.test',
          });
          await submitUnlock(p, acctNew.password);
          const saw2 = await waitUntil(async () => (await p.eval(`document.querySelectorAll('#list .row').length`)) === 2, 15000, 150);
          expect(saw2, 'Did not sync 2nd login after R1');
          p = await restartClean(session);
          await p.waitForSelector('#uf', 15000);
          proxy.setConfig({ offline: true });
          await submitUnlock(p, acctNew.password);
          const openOk = await waitUntil(async () => (await getState(p))?.state?.screen === 'unlocked', 15000, 150);
          expect(openOk && (await bodyText(p)).includes('NewLoginPR12'), `New login was LOST after R2! dmg=${JSON.stringify(dmg)}`);
          for (let i = 1; i <= 5; i++) {
            await p.eval(`chrome.storage.local.set({ qaProbe_${i}: 'v${i}' })`);
            p = i === 5 ? await restartKill(session) : await restartClean(session);
            await p.waitForSelector('#uf', 15000);
          }
          const probes = await getLocalRaw(p, ['qaProbe_1', 'qaProbe_2', 'qaProbe_3', 'qaProbe_4', 'qaProbe_5']);
          expect(Object.keys(probes).length === 5, `Lost probes across 5 restarts: ${JSON.stringify(Object.keys(probes))}`);
          return `New login kept + 5/5 writes survived (dmg=${JSON.stringify(dmg)})`;
        }));

        const acctPw = await mkAcct(`lt_pw_${tag}`);
        await check(`item1-password-changed-${tag}`, () => withFresh(async ({ session, popup }) => {
          await connectViaUi(popup, proxy.url, acctPw);
          const dmg = await doDmg(popup, acctPw);
          freeSmallDisk();
          let p = await restartClean(session);
          await p.waitForSelector('#uf', 15000);
          const newPw = 'Qa2a4-NewPw-Changed-2026!';
          await changeMasterPassword(app, VW_URL, acctPw, newPw);
          await submitUnlock(p, newPw);
          const opened = await waitUntil(async () => (await getState(p))?.state?.screen === 'unlocked', 20000, 150);
          expect(opened, 'New password did not unlock online');
          p = await restartClean(session);
          await p.waitForSelector('#uf', 15000);
          proxy.setConfig({ offline: true });
          await submitUnlock(p, acctPw.password);
          expect((await getState(p))?.state?.screen === 'locked', `OLD password opened offline after R2! dmg=${JSON.stringify(dmg)}`);
          await submitUnlock(p, newPw);
          const newOff = await waitUntil(async () => (await getState(p))?.state?.screen === 'unlocked', 15000, 150);
          expect(newOff, 'NEW password failed offline after R2!');
          return `Old password rejected offline; new opened offline (dmg=${JSON.stringify(dmg)})`;
        }));

        const acctKill = await mkAcct(`lt_kill_${tag}`);
        await check(`item1-sigkill-after-damage-${tag}`, () => withFresh(async ({ session, popup }) => {
          await connectViaUi(popup, proxy.url, acctKill);
          const dmg = await doDmg(popup, acctKill);
          freeSmallDisk();
          let p = await restartKill(session);
          await p.waitForSelector('#uf', 15000);
          await submitUnlock(p, acctKill.password);
          const opened = await waitUntil(async () => (await getState(p))?.state?.screen === 'unlocked', 15000, 150);
          expect(opened, 'Vault did not unlock after SIGKILL R1');
          await p.eval(`chrome.storage.local.set({ qaKillProbe: 'alive' })`);
          p = await restartKill(session);
          await p.waitForSelector('#uf', 15000);
          const got = await getLocalRaw(p, ['qaKillProbe', 'account', 'syncCache']);
          expect(got.qaKillProbe === 'alive' && Boolean(got.account) && Boolean(got.syncCache), `Post-SIGKILL write lost: ${JSON.stringify(Object.keys(got))} dmg=${JSON.stringify(dmg)}`);
          return `SIGKILL repair + write survived 2nd SIGKILL (dmg=${JSON.stringify(dmg)})`;
        }));
      }
    }

    // -----------------------------------------------------------------------
    // GROUP: repair-kills-normal / repair-kills-12mb (Item 2)
    // -----------------------------------------------------------------------
    if (GROUP === 'repair-kills-normal' || GROUP === 'repair-kills-12mb') {
      const is12 = GROUP === 'repair-kills-12mb';
      const repairTrials = is12 ? 16 : 20;
      const signOutTrials = is12 ? 4 : 6;
      const acct = await mkAcct(is12 ? 'rk12' : 'rkn');

      await check(`item2-repair-kills-${is12 ? '12mb' : 'normal'}`, async () => {
        let maxDelay = is12 ? 700 : 140;
        let survivedCount = 0;
        const details = [];
        for (let i = 0; i < repairTrials; i++) {
          const delayMs = Math.floor(Math.random() * maxDelay);
          await withFresh(async ({ session, popup }) => {
            await connectViaUi(popup, proxy.url, acct);
            let expectedRows = 1;
            if (is12) {
              const g = await growVaultTo12Mb(popup);
              expectedRows = g.count;
            }
            await fillUntilRefused(popup);
            freeSmallDisk();
            let p = await restartClean(session);
            await p.waitForSelector('#uf', 15000);
            // Fire unlock (which triggers healNow) without awaiting, then SIGKILL at random delayMs
            p.eval(`chrome.runtime.sendMessage({ type: 'unlock', masterPassword: ${JSON.stringify(acct.password)}, stayDuration: '4h' })`).catch(() => {});
            await sleep(delayMs);
            p = await restartKill(session);
            await p.waitForSelector('#uf', 15000);
            proxy.setConfig({ offline: true });
            await submitUnlock(p, acct.password, 30000);
            const openOk = await waitUntil(async () => (await getState(p))?.state?.screen === 'unlocked', 25000, 150);
            expect(openOk, `Trial ${i + 1} (kill@${delayMs}ms): vault DID NOT OPEN offline!`);
            const rows = await p.eval(`document.querySelectorAll('#list .row').length`);
            expect(rows >= 1, `Trial ${i + 1} (kill@${delayMs}ms): 0 items shown!`);
            if (is12) {
              const scLen = await p.eval(`(globalThis.browser ?? globalThis.chrome).storage.local.get(['syncCache']).then(r => r.syncCache ? JSON.stringify(r.syncCache).length : 0)`);
              expect(scLen >= 12000000, `Trial ${i + 1} (kill@${delayMs}ms): 12 MB vault shrunk! len=${scLen}`);
            }
            const opfs = await listOpfs(p);
            const bkLeft = Object.keys(opfs.files || {}).filter((f) => f.includes('backup'));
            expect(bkLeft.length === 0, `Trial ${i + 1}: backup leftover after recovery: ${JSON.stringify(bkLeft)}`);
            survivedCount++;
            if (i < 5 || i === repairTrials - 1) details.push(`t${i + 1}@${delayMs}ms:ok`);
            proxy.reset();
          });
        }
        return `${survivedCount}/${repairTrials} random SIGKILLs during repair opened offline cleanly (sample: ${details.join(', ')})`;
      }, 600000);

      await check(`item2-signout-kills-${is12 ? '12mb' : 'normal'}`, async () => {
        for (let i = 0; i < signOutTrials; i++) {
          const during = i < Math.ceil(signOutTrials / 2);
          const delayMs = during ? Math.floor(Math.random() * 80) : 400 + Math.floor(Math.random() * 200);
          await withFresh(async ({ session, popup }) => {
            await connectViaUi(popup, proxy.url, acct);
            if (is12) await growVaultTo12Mb(popup);
            await fillUntilRefused(popup);
            freeSmallDisk();
            let p = await restartClean(session);
            await p.waitForSelector('#uf', 15000);
            p.eval(`chrome.runtime.sendMessage({ type: 'signOut' })`).catch(() => {});
            await sleep(delayMs);
            p = await restartKill(session);
            await p.wait(`Boolean(document.querySelector('#sf') || document.querySelector('#uf') || document.querySelector('[data-act=switchAccount]'))`, 15000);
            const st = (await getState(p))?.state;
            if (st?.signOutNote) {
              await p.click('[data-act=switchAccount]');
              await p.waitForSelector('#sf', 15000);
            }
            const finalKeys = await getLocalKeys(p);
            const opfs = await listOpfs(p);
            const leaked = ['account', 'syncCache'].filter((k) => finalKeys.includes(k));
            const bkLeft = Object.keys(opfs.files || {}).filter((f) => f.includes('backup'));
            expect(leaked.length === 0, `Trial ${i + 1} (${during ? 'during' : 'after'}@${delayMs}ms): SIGNED-OUT ACCOUNT RETURNED! ${JSON.stringify(leaked)}`);
            expect(bkLeft.length === 0, `Trial ${i + 1}: OPFS backup left behind: ${JSON.stringify(bkLeft)}`);
          });
        }
        return `${signOutTrials}/${signOutTrials} kills during/after sign out kept account, token, vault, and OPFS backups gone`;
      }, 300000);
    }

    // -----------------------------------------------------------------------
    // GROUP: disk-and-signout16kb (Items 3 & 4)
    // -----------------------------------------------------------------------
    if (GROUP === 'disk-and-signout16kb') {
      for (const spec of [
        { name: '0b', leave: 0, is12: false },
        { name: '16kb', leave: 16 * 1024, is12: false },
        { name: '3mb', leave: 3 * 1024 * 1024, is12: false },
        { name: '12mb-at-0b', leave: 0, is12: true },
      ]) {
        const acct = await mkAcct(`d_${spec.name.replace(/[^a-z0-9]/g, '')}`);
        await check(`item3-disk-${spec.name}`, () => withFresh(async ({ session, popup }) => {
          await connectViaUi(popup, proxy.url, acct);
          if (spec.is12) await growVaultTo12Mb(popup);
          const fillInfo = fillDiskLeavingBytes(spec.leave);
          // Restart while disk is at target free size
          let p = await restartClean(session);
          await p.wait(`Boolean(document.querySelector('#uf') || document.querySelector('[data-act=retryInit]'))`, 15000);
          const timed = async (label, expr) => {
            const t0 = Date.now();
            const res = await withTimeout(label, 12000, () => p.eval(expr));
            return { ms: Date.now() - t0, ok: res?.ok, hasErr: Boolean(res?.error), screen: res?.state?.screen || '', rawType: typeof res };
          };
          const gs1 = await timed('getState', `chrome.runtime.sendMessage({ type: 'getState' })`);
          const lk = await timed('lock', `chrome.runtime.sendMessage({ type: 'lock' })`);
          const ul = await timed('unlock', `chrome.runtime.sendMessage({ type: 'unlock', masterPassword: ${JSON.stringify(acct.password)}, stayDuration: '4h' })`);
          // 3 in a row + 2nd popup
          const p2 = await openExtraChromePage(session);
          const seq = await Promise.all([
            timed('getState-a', `chrome.runtime.sendMessage({ type: 'getState' })`),
            timed('lock-b', `chrome.runtime.sendMessage({ type: 'lock' })`),
            withTimeout('p2-getState', 12000, () => p2.eval(`chrome.runtime.sendMessage({ type: 'getState' })`).then((r) => ({ ok: r?.ok, screen: r?.state?.screen }))),
          ]);
          await p2.close();
          const so = await timed('signOut', `chrome.runtime.sendMessage({ type: 'signOut' })`);
          const rs = await timed('resetLocal', `chrome.runtime.sendMessage({ type: 'resetLocal' })`);
          const allBounded = [gs1, lk, ul, so, rs].every((x) => x.ms < 10000);
          expect(allBounded, `Action exceeded 10s! ${JSON.stringify({ gs1, lk, ul, so, rs })}`);
          // Free space: check both without restart and with restart
          freeSmallDisk();
          const afterFreeNoRestart = await timed('afterFree-reset', `chrome.runtime.sendMessage({ type: 'resetLocal' })`);
          p = await restartClean(session);
          await p.waitForSelector('#sf', 15000);
          const opfs = await listOpfs(p);
          return { fillInfo, gs1, lk, ul, seq, so, rs, afterFreeNoRestart, opfs: Object.keys(opfs.files || {}) };
        }));
      }

      // Item 4: reproduce signOut returning ok=undefined on 16 KB disk (10 trials)
      const acctSo = await mkAcct('so16k');
      await check('item4-signout-16kb-ok-undefined', async () => {
        const trials = [];
        for (let i = 0; i < 10; i++) {
          await withFresh(async ({ session, popup }) => {
            await connectViaUi(popup, proxy.url, acctSo);
            fillDiskLeavingBytes(16 * 1024);
            let p = await restartClean(session);
            await p.wait(`Boolean(document.querySelector('#uf') || document.querySelector('[data-act=retryInit]'))`, 15000);
            const raw = await withTimeout(`so16k-${i}`, 12000, () => p.eval(`(async () => {
              try {
                const res = await chrome.runtime.sendMessage({ type: 'signOut' });
                return { resType: typeof res, ok: res?.ok, error: res?.error || null, screen: res?.state?.screen || null, signOutNote: res?.state?.signOutNote || null };
              } catch (e) {
                return { threw: String(e) };
              }
            })()`));
            const uiText = await bodyText(p);
            const locKeys = await getLocalKeys(p);
            const opfs = await listOpfs(p);
            const accountStill = locKeys.includes('account');
            const clearlyMarked = Boolean(raw.signOutNote) || uiText.includes('Sign out again') || uiText.includes('couldn’t') || raw.ok === false;
            expect(!accountStill || clearlyMarked || raw.screen === 'setup', `Trial ${i}: silent unfinished sign-out! raw=${JSON.stringify(raw)} ui="${uiText.slice(0, 140)}"`);
            trials.push({ i, raw, accountStill, opfs: Object.keys(opfs.files || {}) });
          });
        }
        const undefCount = trials.filter((t) => t.raw.ok === undefined).length;
        return { undefCount, trials };
      }, 300000);
    }

    // -----------------------------------------------------------------------
    // GROUP: opfs-and-unfinished (Items 5, 6, 8)
    // -----------------------------------------------------------------------
    if (GROUP === 'opfs-and-unfinished') {
      for (const mode of ['refuse', 'hang']) {
        const acct = await mkAcct(`opfs_${mode}`);
        await check(`item5-opfs-existing-${mode}`, async () => {
          const extDir = makeExtCopy(distDir);
          const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), `nk-2a4-opfs-${mode}-`));
          let s = null;
          try {
            s = (await launchBrowserSession('chrome', { extDir, profileDir, headless: true })).session;
            let p = await s.openPopup();
            await connectViaUi(p, proxy.url, acct);
            await stopClean(s);

            replaceExtInPlace(extDir, distDir, { opfsMode: mode });
            await s.launch();
            p = await s.openPopup();
            await p.wait(`Boolean(document.querySelector('#uf') || document.querySelector('[data-act=retryInit]'))`, 15000);
            const hasRetry = await p.eval(`Boolean(document.querySelector('[data-act=retryInit]'))`);
            expect(!hasRetry, `Existing healthy vault blocked on unreadable screen with OPFS=${mode}!`);
            await submitUnlock(p, acct.password);
            const opened = await waitUntil(async () => (await getState(p))?.state?.screen === 'unlocked', 20000, 150);
            expect(opened, `Healthy vault did not open with OPFS=${mode}`);

            const tSo = Date.now();
            const so = await withTimeout(`so-${mode}`, 15000, () => p.eval(`chrome.runtime.sendMessage({ type: 'signOut' })`));
            const soMs = Date.now() - tSo;
            expect(so && so.ok === false && Boolean(so.error), `Expected honest OPFS warning on signOut with OPFS=${mode}, got ${JSON.stringify(so)}`);

            const tRs = Date.now();
            const rs = await withTimeout(`rs-${mode}`, 15000, () => p.eval(`chrome.runtime.sendMessage({ type: 'resetLocal' })`));
            const rsMs = Date.now() - tRs;
            expect(rs && rs.ok === false && Boolean(rs.error), `Expected honest OPFS warning on resetLocal with OPFS=${mode}, got ${JSON.stringify(rs)}`);
            return { mode, opened, soMs, soErr: so.error, rsMs, rsErr: rs.error };
          } finally {
            try { if (s) await s.stop(); } catch {}
            fs.rmSync(profileDir, { recursive: true, force: true });
            fs.rmSync(extDir, { recursive: true, force: true });
          }
        });

        await check(`item5-opfs-fresh-${mode}`, () => withFresh(async ({ popup }) => {
          await popup.wait(`Boolean(document.querySelector('#sf') || document.querySelector('[data-act=retryInit]'))`, 15000);
          const hasRetry = await popup.eval(`Boolean(document.querySelector('[data-act=retryInit]'))`);
          const text = await bodyText(popup);
          expect(!hasRetry, `Fresh profile stuck on unreadable screen with OPFS=${mode}! text="${text.slice(0, 180)}"`);
          return `Fresh profile showed #sf cleanly with OPFS=${mode}`;
        }, { opfsMode: mode, useSmallDisk: false }));
      }

      // Item 6: unfinished sign-out -> restart -> finish -> sign in with Account B -> restart
      const acctA = await mkAcct('i6_a');
      const acctB = await mkAcct('i6_b');
      await check('item6-unfinished-signout-then-account-b', async () => {
        const extDir = makeExtCopy(distDir, { opfsMode: 'refuse-backup-remove' });
        const profileDir = fs.mkdtempSync(path.join(SMALL_DISK || os.tmpdir(), 'nk-2a4-i6-'));
        let s = null;
        try {
          s = (await launchBrowserSession('chrome', { extDir, profileDir, headless: true })).session;
          let p = await s.openPopup();
          await connectViaUi(p, proxy.url, acctA);
          // Plant a backup file so refuse-backup-remove forces unfinished sign-out
          await p.eval(`(async () => {
            const root = await navigator.storage.getDirectory();
            const fh = await root.getFileHandle('nk-backup.json', { create: true });
            const w = await fh.createWritable();
            await w.write(JSON.stringify({ v: 1, gen: 1, epoch: 1, deviceId: 'old', data: { account: { email: 'old' } } }));
            await w.close();
          })()`);
          const so1 = await p.eval(`chrome.runtime.sendMessage({ type: 'signOut' })`);
          expect(so1?.ok === false && Boolean(so1?.state?.signOutNote), `Did not trigger unfinished sign-out: ${JSON.stringify(so1)}`);
          await stopClean(s);

          // Restart with clean OPFS so user can finish sign-out
          replaceExtInPlace(extDir, distDir);
          await s.launch();
          p = await s.openPopup();
          await p.waitForSelector('#sf', 15000);
          const keysAfterFinish = await getLocalKeys(p);
          expect(!keysAfterFinish.includes('account') && !keysAfterFinish.includes('syncCache'), 'Account A returned after finishing sign-out!');

          // Sign in with Account B, restart, confirm B intact and A gone
          await connectViaUi(p, proxy.url, acctB);
          p = await restartClean(s);
          await p.waitForSelector('#uf', 15000);
          const stB = (await getState(p))?.state;
          expect(stB?.email === acctB.email, `Wrong email after restart! expected=${acctB.email} got=${stB?.email}`);
          await submitUnlock(p, acctB.password);
          const bOpen = await waitUntil(async () => (await getState(p))?.state?.screen === 'unlocked', 15000, 150);
          expect(bOpen && (await bodyText(p)).includes('Item2a4 i6_b One') && !(await bodyText(p)).includes('Item2a4 i6_a One'), 'Account B wiped or Account A leaked!');
          return `Finished unfinished sign-out -> signed in B -> restarted -> A gone, B intact`;
        } finally {
          try { if (s) await s.stop(); } catch {}
          fs.rmSync(profileDir, { recursive: true, force: true });
          fs.rmSync(extDir, { recursive: true, force: true });
        }
      });

      // Item 8: OPFS content audit vs storage.local
      const acctAud = await mkAcct('i8_aud');
      await check('item8-opfs-content-audit', () => withFresh(async ({ session, popup }) => {
        await connectViaUi(popup, proxy.url, acctAud);
        const sess = await getSess(popup, ['userKeyB64', 'accessToken']);
        const locBefore = await popup.eval(`chrome.storage.local.get(null)`);
        const locStr = JSON.stringify(locBefore);
        // Delete nk-clean and trigger a real healNow backup (refuse-backup-remove keeps nk-backup.json so we can read and audit it!)
        await popup.eval(`(async () => {
          const root = await navigator.storage.getDirectory();
          await root.removeEntry('nk-clean').catch(() => {});
        })()`);
        let p = await restartClean(session);
        await p.waitForSelector('#uf', 15000);
        await submitUnlock(p, acctAud.password);
        await waitUntil(async () => (await getState(p))?.state?.screen === 'unlocked', 15000, 150);
        const pre = await readOpfsTexts(p);
        // Read plaintext secrets to check inside OPFS
        const secrets = {
          masterPassword: acctAud.password,
          userKeyB64: sess.userKeyB64 || '',
          accessToken: sess.accessToken || '',
          itemName: 'Item2a4 i8_aud One',
          email: acctAud.email,
        };
        const findings = {};
        for (const [fname, content] of Object.entries(pre)) {
          findings[fname] = {
            size: content.length,
            hasMasterPassword: Boolean(secrets.masterPassword && content.includes(secrets.masterPassword)),
            hasUserKeyB64: Boolean(secrets.userKeyB64 && content.includes(secrets.userKeyB64)),
            hasAccessToken: Boolean(secrets.accessToken && content.includes(secrets.accessToken)),
            hasItemName: Boolean(content.includes(secrets.itemName)),
            hasEmail: Boolean(content.includes(secrets.email)),
            emailAlsoInLocal: locStr.includes(secrets.email),
          };
          expect(!findings[fname].hasMasterPassword && !findings[fname].hasUserKeyB64 && !findings[fname].hasAccessToken && !findings[fname].hasItemName, `SECRET LEAK in OPFS ${fname}! ${JSON.stringify(findings[fname])}`);
        }
        expect(Boolean(findings['nk-backup.json']), `Expected nk-backup.json to be captured for audit; got ${JSON.stringify(Object.keys(findings))}`);
        return { opfsFiles: findings, localKeys: Object.keys(locBefore).sort() };
      }, { useSmallDisk: false, opfsMode: 'refuse-backup-remove' }));
    }

    // -----------------------------------------------------------------------
    // GROUP: upgrade (Item 7: 91085c9 -> 5253dd9, healthy and damaged)
    // -----------------------------------------------------------------------
    if (GROUP === 'upgrade') {
      expect(BASE_DIST && fs.existsSync(BASE_DIST), 'BASE_DIST not set for upgrade test');
      for (const kind of ['healthy', 'damaged']) {
        const acct = await mkAcct(`upg_${kind}`);
        await check(`item7-upgrade-${kind}`, async () => {
          const extDir = makeExtCopy(BASE_DIST);
          const profileDir = fs.mkdtempSync(path.join(SMALL_DISK || os.tmpdir(), `nk-2a4-upg-${kind}-`));
          let s = null;
          try {
            s = (await launchBrowserSession('chrome', { extDir, profileDir, headless: true })).session;
            let p = await s.openPopup();
            await connectViaUi(p, proxy.url, acct);
            if (kind === 'damaged') {
              await fillUntilRefused(p);
              freeSmallDisk();
              p = await restartClean(s);
              await p.waitForSelector('#uf', 15000);
            }
            await stopClean(s);

            // Upgrade in place to PR 12 dist on exact same profile
            replaceExtInPlace(extDir, distDir);
            await s.launch();
            p = await s.openPopup();
            await p.waitForSelector('#uf', 15000);
            await p.eval(`chrome.storage.local.set({ qaUpgProbe: 'after' })`);
            p = await restartClean(s);
            await p.waitForSelector('#uf', 15000);
            const probeSurvived = (await getLocalRaw(p, ['qaUpgProbe'])).qaUpgProbe === 'after';
            const opfs = await listOpfs(p);
            await submitUnlock(p, acct.password);
            const opened = await waitUntil(async () => (await getState(p))?.state?.screen === 'unlocked', 20000, 150);
            const items = opened ? await p.eval(`document.querySelectorAll('#list .row').length`) : 0;
            return { kind, opened, items, probeSurvived, opfs: Object.keys(opfs.files || {}) };
          } finally {
            freeSmallDisk();
            try { if (s) await s.stop(); } catch {}
            fs.rmSync(profileDir, { recursive: true, force: true });
            fs.rmSync(extDir, { recursive: true, force: true });
          }
        });
      }
    }

    // -----------------------------------------------------------------------
    // GROUP: perf (Item 9: normal use latency vs 91085c9)
    // -----------------------------------------------------------------------
    if (GROUP === 'perf') {
      expect(BASE_DIST && fs.existsSync(BASE_DIST), 'BASE_DIST not set for perf test');
      const acctBase = await mkAcct('perf_base');
      const acctPr12 = await mkAcct('perf_pr12');
      const measure = async (label, extSrc, acct) => withFresh(async ({ popup }) => {
        await connectViaUi(popup, proxy.url, acct);
        const unlocks = [], locks = [], syncs = [];
        for (let i = 0; i < 5; i++) {
          await popup.waitForSelector('.foot [data-act=lock]', 15000);
          const tL = Date.now();
          await lockViaUi(popup);
          locks.push(Date.now() - tL);
          const tU = Date.now();
          await submitUnlock(popup, acct.password);
          await waitUntil(async () => (await getState(popup))?.state?.screen === 'unlocked', 15000, 50);
          await popup.waitForSelector('.foot [data-act=sync]', 15000);
          unlocks.push(Date.now() - tU);
          const tS = Date.now();
          await popup.click('.foot [data-act=sync]');
          await waitUntil(async () => !(await getState(popup))?.state?.syncing, 15000, 50);
          syncs.push(Date.now() - tS);
        }
        const opfs = await listOpfs(popup);
        const med = (a) => { const s = [...a].sort((x, y) => x - y); return s[Math.floor(s.length / 2)]; };
        return { label, unlockMedMs: med(unlocks), lockMedMs: med(locks), syncMedMs: med(syncs), unlocks, locks, syncs, opfs: Object.keys(opfs.files || {}) };
      }, { useSmallDisk: false, extSrc });

      await check('item9-perf-compare', async () => {
        const base = await measure('91085c9', BASE_DIST, acctBase);
        const pr12 = await measure('5253dd9', distDir, acctPr12);
        const backupCreated = pr12.opfs.some((f) => f.includes('backup'));
        expect(!backupCreated, `Unexpected repair backup created during healthy use: ${JSON.stringify(pr12.opfs)}`);
        return {
          base,
          pr12,
          deltaMs: {
            unlock: pr12.unlockMedMs - base.unlockMedMs,
            lock: pr12.lockMedMs - base.lockMedMs,
            sync: pr12.syncMedMs - base.syncMedMs,
          },
        };
      });
    }

    // -----------------------------------------------------------------------
    // GROUP: firefox (sign out, switch account, no OPFS use)
    // -----------------------------------------------------------------------
    if (GROUP === 'firefox') {
      for (const act of ['signout', 'switch-account']) {
        const acct = await mkAcct(`ff_${act.replace('-', '')}`);
        await check(`ff-${act}-no-opfs`, () => withFresh(async ({ session, popup }) => {
          await connectViaUi(popup, proxy.url, acct);
          if (act === 'switch-account') await lockViaUi(popup);
          const opfsBefore = await listOpfs(popup);
          const nkBefore = Object.keys(opfsBefore.files || {}).filter((f) => f.startsWith('nk-'));
          expect(nkBefore.length === 0, `Firefox unexpectedly created OPFS files: ${JSON.stringify(nkBefore)}`);
          if (act === 'signout') {
            await popup.click('.foot [data-act=settings]');
            await popup.waitForSelector('[data-act=signOut]', 10000);
            await popup.click('[data-act=signOut]');
          } else {
            await popup.click('[data-act=switchAccount]');
          }
          await popup.waitForSelector('#sf', 15000);
          const p = await restartClean(session);
          await p.waitForSelector('#sf', 15000);
          const keys = await getLocalKeys(p);
          expect(!keys.includes('account') && !keys.includes('syncCache'), `Firefox ${act} left data: ${JSON.stringify(keys)}`);
          const opfsAfter = await listOpfs(p);
          const nkAfter = Object.keys(opfsAfter.files || {}).filter((f) => f.startsWith('nk-'));
          expect(nkAfter.length === 0, `Firefox unexpectedly created OPFS files after ${act}: ${JSON.stringify(nkAfter)}`);
          return `Clean, zero nk-* OPFS files`;
        }, { useSmallDisk: false }));
      }
    }
  } finally {
    await proxy.stop().catch(() => {});
  }

  const summary = {
    group: GROUP,
    browser: BROWSER,
    label: LABEL,
    pass: checks.filter((c) => c.status === 'PASS').length,
    fail: checks.filter((c) => c.status === 'FAIL').length,
    checks,
  };
  if (REPORT_PATH) {
    fs.mkdirSync(path.dirname(REPORT_PATH), { recursive: true });
    fs.writeFileSync(REPORT_PATH, JSON.stringify(summary, null, 2));
  }
  log(`SUMMARY pass=${summary.pass} fail=${summary.fail}`);
  if (summary.fail > 0) process.exit(1);
  process.exit(0);
}

run().catch((err) => {
  process.stderr.write(`FATAL: ${err.stack || err}\n`);
  process.exit(1);
});
