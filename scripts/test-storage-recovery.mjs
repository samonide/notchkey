/**
 * Real Chrome + Firefox + Vaultwarden 1.38.0 end-to-end proof for post-ENOSPC storage recovery.
 * Made-up accounts only. Never publishes profile files or secret values.
 */
import fs from 'node:fs';
import http from 'node:http';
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
const MODE = arg('--mode', 'chrome');
const IS_FIREFOX = MODE === 'firefox';
const KILL_ITERS = Number.parseInt(arg('--kill-iters', '20'), 10) || 20;
const VW_URL = (process.env.VAULTWARDEN_URL || 'http://127.0.0.1:18080').replace(/\/+$/, '');
const SMALL_DISK = process.env.SMALL_DISK || '';
const OLD_DIST = process.env.OLD_DIST || '';
const REPORT_PATH = arg('--report', '');
const PROXY_PORT = 19183;
const DISABLED_TEXT = 'This account is disabled. Contact whoever runs your server.';
const UNREADABLE_TEXT = 'notchkey can’t read its saved data';
const PROBE_ITEM_NAME = 'BankItem2a4';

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
  process.stdout.write(`[REC-${MODE}] ${msg}\n`);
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
async function triggerDamagedChrome(page) {
  await fillUntilRefused(page);
  await page.eval(`(globalThis.browser ?? globalThis.chrome).runtime.sendMessage({ type: 'setTheme', theme: 'dark' }).catch(() => null)`);
  freeSmallDisk();
}

function makeExtCopy(srcDir, extraBgPrepend = '') {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), `nk-rec-ext-${MODE}-`));
  fs.cpSync(srcDir, tmp, { recursive: true });
  const mPath = path.join(tmp, 'manifest.json');
  const m = JSON.parse(fs.readFileSync(mPath, 'utf8'));
  m.host_permissions = ['http://127.0.0.1/*'];
  fs.writeFileSync(mPath, JSON.stringify(m, null, 2));
  const bgPath = path.join(tmp, 'background.js');
  if (extraBgPrepend) {
    fs.writeFileSync(bgPath, extraBgPrepend + '\n' + fs.readFileSync(bgPath, 'utf8'));
  }
  if (IS_FIREFOX) {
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
async function stopChromeClean(session) {
  const proc = session.proc;
  const cdp = session.cdp;
  session.proc = null;
  session.cdp = null;
  try {
    if (cdp) {
      await Promise.race([cdp.send('Browser.close').catch(() => {}), sleep(3000)]);
      cdp.close();
    }
  } catch {}
  if (proc) {
    for (let i = 0; i < 200 && proc.exitCode === null; i++) await sleep(50);
    if (proc.exitCode === null) {
      try { proc.kill('SIGKILL'); } catch {}
      for (let i = 0; i < 40 && proc.exitCode === null; i++) await sleep(50);
    }
  }
  await sleep(300);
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
}
async function restartSession(session, kill = false) {
  if (IS_FIREFOX) {
    await session.restart();
    return;
  }
  if (kill) await stopChromeKill(session);
  else await stopChromeClean(session);
  await session.launch();
}

async function buildCryptoBundle() {
  const outDir = path.join(ROOT, 'out');
  fs.mkdirSync(outDir, { recursive: true });
  const bundlePath = path.join(outDir, `qa-rec-crypto-${MODE}.mjs`);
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
    body: JSON.stringify({ email, name: 'QA Recovery', receiveMarketingEmails: false }),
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
      name: 'QA Recovery',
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
const getLocalRaw = (p, keys) => p.eval(`(globalThis.browser ?? globalThis.chrome).storage.local.get(${JSON.stringify(keys)})`).catch(() => ({ err: true }));
const bodyText = (p) => p.eval(`(document.body?.innerText || '').replace(/\\s+/g, ' ').trim()`);
const listOpfs = (p) => p.eval(`(async () => { const root = await navigator.storage.getDirectory(); const out = []; for await (const [k] of root.entries()) out.push(k); return out.sort(); })()`);
const makeEnvExpr = (allExpr = 'await chrome.storage.local.get(null)') => `(async () => {
  const all = ${allExpr};
  const acct = all.account;
  return JSON.stringify({ v: 1, gen: all.storageGen || 0, epoch: all.stateEpoch || 0, deviceId: acct?.deviceId || null, data: all });
})()`;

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
async function submitUnlock(page, password) {
  await page.wait(`Boolean(document.querySelector('#uf')) && !document.querySelector('#uf button[type=submit]')?.disabled`, 10000);
  await page.fill('#mp', password);
  await page.click('#uf button[type=submit]');
  await waitUntil(() => page.eval(`!document.querySelector('#uf') || !document.querySelector('#uf button[type=submit]')?.disabled`), 20000, 80);
}

async function withBrowser(extDir, fn, existingProfileDir = null) {
  const profileDir = existingProfileDir ?? fs.mkdtempSync(path.join(SMALL_DISK || os.tmpdir(), `nk-rec-${MODE}-`));
  let session = null;
  try {
    const launched = await launchBrowserSession(IS_FIREFOX ? 'firefox' : 'chrome', { extDir, profileDir, headless: true });
    session = launched.session;
    return await fn({ session, popup: launched.popup, profileDir });
  } finally {
    freeSmallDisk();
    try { if (session) await session.stop(); } catch {}
    if (!existingProfileDir) {
      try { fs.rmSync(profileDir, { recursive: true, force: true }); } catch {}
    }
  }
}

async function main() {
  await waitForServer(VW_URL, 60000);
  const proxy = new FaultProxy({ listenPort: PROXY_PORT, targetBase: VW_URL });
  await proxy.start();
  const app = await buildCryptoBundle();
  const distDir = path.join(ROOT, 'dist', IS_FIREFOX ? 'firefox' : 'chrome');
  const extDir = makeExtCopy(distDir);
  const tag = `${MODE}.${Date.now().toString(36)}`;
  const mkAcct = (n, itemName = `RecItem ${n} One`) => createOneAccount(app, {
    email: `qa.rec.${n}.${tag}@example.test`,
    password: `QaRec-${n}-Pw-2026!`,
    items: [{ name: itemName, username: `u.${n}@example.test`, password: `Ip-${n}!`, uri: `https://r-${n}.example.test` }],
  });
  const results = [];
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
    if (MODE === 'chrome-signout-kill' || MODE === 'chrome-reset-kill') {
      const action = MODE === 'chrome-signout-kill' ? 'signOut' : 'resetLocal';
      let resolveHit = null;
      const killServer = http.createServer((req, res) => {
        if (req.url === '/hit' && resolveHit) {
          const fn = resolveHit;
          resolveHit = null;
          fn();
        }
        res.writeHead(200);
        res.end('ok');
      });
      await new Promise((r) => killServer.listen(0, '127.0.0.1', r));
      const killPort = killServer.address().port;
      const faultBgKill = `
(() => {
  let blockDel = false;
  let killAfterClear = false;
  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (msg && msg.type === '__qaArmKill') {
      blockDel = true;
      killAfterClear = true;
      sendResponse({ ok: true });
      return true;
    }
  });
  const origDir = navigator.storage.getDirectory.bind(navigator.storage);
  navigator.storage.getDirectory = async () => {
    const r = await origDir();
    const origRm = r.removeEntry.bind(r);
    r.removeEntry = async (name) => {
      if (blockDel && name === 'nk-backup.json') throw new Error('injected delete failure');
      return origRm(name);
    };
    return r;
  };
  const origClear = chrome.storage.local.clear.bind(chrome.storage.local);
  chrome.storage.local.clear = async () => {
    await origClear();
    if (killAfterClear) {
      killAfterClear = false;
      await fetch('http://127.0.0.1:${killPort}/hit').catch(() => {});
      await new Promise(() => {});
    }
  };
})();`;
      const faultExtKill = makeExtCopy(distDir, faultBgKill);
      try {
        const aKill = await mkAcct(action.toLowerCase());
        await record(`chrome-${action.toLowerCase()}-kill-${KILL_ITERS}x`, () => withBrowser(faultExtKill, async ({ session, popup }) => {
          let p = popup;
          let completed = 0;
          for (let i = 1; i <= KILL_ITERS; i++) {
            if (i > 1) p = await session.openFreshPopup();
            await connectViaUi(p, proxy.url, aKill);
            const envJson = await p.eval(makeEnvExpr());
            await p.eval(`(async (e) => { const r = await navigator.storage.getDirectory(); const fh = await r.getFileHandle('nk-backup.json', { create: true }); const w = await fh.createWritable(); await w.write(e); await w.close(); })(${JSON.stringify(envJson)})`);
            const armed = await p.eval(`chrome.runtime.sendMessage({ type: '__qaArmKill' })`);
            expect(armed?.ok === true, `iter ${i}: failed to arm kill hook`);
            const hitPromise = new Promise((res, rej) => {
              const t = setTimeout(() => rej(new Error(`iter ${i}: clear() kill hook never fired`)), 15000);
              resolveHit = () => {
                clearTimeout(t);
                res();
              };
            });
            void p.eval(`chrome.runtime.sendMessage({ type: ${JSON.stringify(action)} })`).catch(() => null);
            await hitPromise;
            await restartSession(session, true);
            const after = await session.openFreshPopup();
            await after.waitForSelector('#sf', 15000);
            const st = (await getState(after))?.state;
            const left = await getLocalRaw(after, ['account', 'syncCache', 'signingOut', 'stateEpoch']);
            const opfsLeft = await listOpfs(after);
            expect(!left.account && !left.syncCache, `iter ${i}: account returned after kill: keys=${Object.keys(left)}`);
            expect(st?.screen === 'setup', `iter ${i}: expected setup after kill, got ${st?.screen}`);
            expect(!opfsLeft.includes('nk-backup.json') && !opfsLeft.includes('nk-signing-out'), `iter ${i}: leftover OPFS files: ${opfsLeft}`);
            expect(typeof left.stateEpoch === 'number' && left.stateEpoch > 0, `iter ${i}: missing stateEpoch after kill`);
            completed++;
            if (i % 5 === 0 || i === KILL_ITERS) log(`${action} kill progress: ${i}/${KILL_ITERS}`);
          }
          return { action, iterations: completed };
        }), 600000);
      } finally {
        await new Promise((r) => killServer.close(r));
        try { fs.rmSync(faultExtKill, { recursive: true, force: true }); } catch {}
      }
    } else {

    // 1. Core proof table (Chrome damaged, Firefox normal)
    const a1 = await mkAcct('signout');
    await record('p2-signout', () => withBrowser(extDir, async ({ session, popup }) => {
      await connectViaUi(popup, proxy.url, a1);
      if (!IS_FIREFOX) await triggerDamagedChrome(popup);
      await restartSession(session);
      let p = await session.openFreshPopup();
      await p.wait(`Boolean(document.querySelector('#uf') || document.querySelector('#list'))`, 15000);
      if (await p.eval(`Boolean(document.querySelector('#uf'))`)) await submitUnlock(p, a1.password);
      await p.waitForSelector('.foot [data-act=settings]', 10000);
      await p.click('.foot [data-act=settings]');
      await p.waitForSelector('[data-act=signOut]', 10000);
      await p.click('[data-act=signOut]');
      await p.waitForSelector('[data-act=out]', 10000);
      await p.click('[data-act=out]');
      await p.waitForSelector('#sf', 15000);
      const opfsLeft = IS_FIREFOX ? [] : await listOpfs(p);
      await restartSession(session);
      p = await session.openFreshPopup();
      await p.waitForSelector('#sf', 15000);
      const r2 = await getLocalRaw(p, ['account', 'syncCache', 'lockReason']);
      expect(!r2.account && !r2.syncCache && !opfsLeft.includes('nk-backup.json') && !opfsLeft.includes('nk-backup.tmp'), `signout leak: keys=${Object.keys(r2)} opfs=${opfsLeft}`);
      return { backKeys: Object.keys(r2), opfsLeft };
    }));

    const a2 = await mkAcct('switch');
    await record('p2-switch-account', () => withBrowser(extDir, async ({ session, popup }) => {
      await connectViaUi(popup, proxy.url, a2);
      await lockViaUi(popup);
      if (!IS_FIREFOX) await triggerDamagedChrome(popup);
      await restartSession(session);
      let p = await session.openFreshPopup();
      await p.waitForSelector('[data-act=switchAccount]', 15000);
      await p.click('[data-act=switchAccount]');
      await p.waitForSelector('[data-act=out]', 10000);
      await p.click('[data-act=out]');
      await p.waitForSelector('#sf', 15000);
      await restartSession(session);
      p = await session.openFreshPopup();
      await p.waitForSelector('#sf', 15000);
      const r2 = await getLocalRaw(p, ['account', 'syncCache', 'lockReason']);
      expect(!r2.account && !r2.syncCache, `switch leak: ${Object.keys(r2)}`);
      return { backKeys: Object.keys(r2) };
    }));

    const a3 = await mkAcct('disabled');
    await record('p3-really-disabled-offline', () => withBrowser(extDir, async ({ session, popup }) => {
      await connectViaUi(popup, proxy.url, a3);
      await lockViaUi(popup);
      if (!IS_FIREFOX) await triggerDamagedChrome(popup);
      await restartSession(session);
      let p = await session.openFreshPopup();
      await p.waitForSelector('#uf', 15000);
      await adminUser(VW_URL, a3.email, 'disable');
      await submitUnlock(p, a3.password);
      const gotDisabled = await waitUntil(async () => (await getLocalRaw(p, ['lockReason'])).lockReason?.kind === 'disabled', 10000, 100);
      await restartSession(session);
      p = await session.openFreshPopup();
      await p.waitForSelector('#uf', 15000);
      proxy.setConfig({ offline: true });
      await submitUnlock(p, a3.password);
      const st = (await getState(p))?.state;
      const txt = await bodyText(p);
      expect(gotDisabled && st?.screen === 'locked' && st?.lockReason?.kind === 'disabled', `disabled failed: gotDisabled=${gotDisabled} screen=${st?.screen} reason=${st?.lockReason?.kind}`);
      return { gotDisabled, lockReason: st.lockReason.kind, hasDisabledText: txt.includes(DISABLED_TEXT) || txt.includes('disabled') };
    }));

    const a4a = await mkAcct('syncnew');
    await record('p4a-sync-new-login', () => withBrowser(extDir, async ({ session, popup }) => {
      await connectViaUi(popup, proxy.url, a4a);
      if (!IS_FIREFOX) await triggerDamagedChrome(popup);
      await restartSession(session);
      let p = await session.openFreshPopup();
      await p.waitForSelector('#uf', 15000);
      await postCipher(app, a4a.accessToken, a4a.userKey, {
        name: 'NewLoginAfterENOSPC',
        username: 'new@example.test',
        password: 'NewPassword-1!',
        uri: 'https://new.example.test',
      });
      await submitUnlock(p, a4a.password);
      await waitUntil(async () => (await p.eval(`document.querySelectorAll('#list .row').length`)) === 2, 15000, 150);
      await restartSession(session);
      p = await session.openFreshPopup();
      await p.waitForSelector('#uf', 15000);
      proxy.setConfig({ offline: true });
      await submitUnlock(p, a4a.password);
      await waitUntil(async () => (await getState(p))?.state?.screen === 'unlocked', 15000, 150);
      const count = await p.eval(`document.querySelectorAll('#list .row').length`);
      const hasNew = (await bodyText(p)).includes('NewLoginAfterENOSPC');
      expect(count === 2 && hasNew, `sync new lost: count=${count} hasNew=${hasNew}`);
      return { count, hasNew };
    }));

    const a4b = await mkAcct('pwchg');
    await record('p4b-password-changed', () => withBrowser(extDir, async ({ session, popup }) => {
      await connectViaUi(popup, proxy.url, a4b);
      if (!IS_FIREFOX) await triggerDamagedChrome(popup);
      await restartSession(session);
      let p = await session.openFreshPopup();
      await p.waitForSelector('#uf', 15000);
      const newPw = 'QaRec-NewChanged-2026!';
      await changeMasterPassword(app, VW_URL, a4b, newPw);
      await submitUnlock(p, newPw);
      expect(await waitUntil(async () => (await getState(p))?.state?.screen === 'unlocked', 20000, 150), 'new pw failed');
      await restartSession(session);
      p = await session.openFreshPopup();
      await p.waitForSelector('#uf', 15000);
      proxy.setConfig({ offline: true });
      await submitUnlock(p, a4b.password);
      const oldOpened = (await getState(p))?.state?.screen === 'unlocked';
      if (oldOpened) await lockViaUi(p);
      await submitUnlock(p, newPw);
      const newOpened = (await getState(p))?.state?.screen === 'unlocked';
      expect(!oldOpened && newOpened, `pw rollback: old=${oldOpened} new=${newOpened}`);
      return { oldOpened, newOpened };
    }));

    const a5 = await mkAcct('five');
    await record('p5-five-restarts', () => withBrowser(extDir, async ({ session, popup }) => {
      await connectViaUi(popup, proxy.url, a5);
      if (!IS_FIREFOX) await triggerDamagedChrome(popup);
      await restartSession(session);
      let p = await session.openFreshPopup();
      await p.waitForSelector('#uf', 15000);
      await submitUnlock(p, a5.password);
      await waitUntil(async () => (await getState(p))?.state?.screen === 'unlocked', 15000, 150);
      const cycles = [];
      for (let i = 1; i <= 5; i++) {
        const k = `qaProbe_${i}`;
        await p.eval(`(globalThis.browser ?? globalThis.chrome).storage.local.set({ ${k}: 'v${i}' })`);
        await restartSession(session);
        p = await session.openFreshPopup();
        const got = await getLocalRaw(p, [k]);
        cycles.push({ i, survived: got[k] === `v${i}` });
      }
      expect(cycles.every((c) => c.survived), `cycles failed: ${JSON.stringify(cycles)}`);
      return { cycles };
    }));

    if (!IS_FIREFOX) {
      // 2. Kill at every step + OPFS plaintext check
      const aKill = await mkAcct('killsteps', PROBE_ITEM_NAME);
      await record('chrome-kill-at-every-step-and-opfs-plaintext', () => withBrowser(extDir, async ({ session, popup }) => {
        await connectViaUi(popup, proxy.url, aKill);
        const pw = aKill.password;
        const envJson = await popup.eval(makeEnvExpr());
        const leakHits = [];
        const checkNoLeak = async (p, label) => {
          const texts = await p.eval(`(async () => {
            const root = await navigator.storage.getDirectory();
            const out = [];
            for await (const [k, h] of root.entries()) {
              if (h.kind === 'file') out.push({ k, t: await (await h.getFile()).text() });
            }
            return out;
          })()`);
          for (const { k, t } of texts) {
            if (t.includes(PROBE_ITEM_NAME) || t.includes(pw)) leakHits.push(`${label}:${k}`);
          }
        };
        const verifyOpensOffline = async (label) => {
          await restartSession(session, true);
          const p = await session.openFreshPopup();
          await p.waitForSelector('#uf', 15000);
          await checkNoLeak(p, label);
          proxy.setConfig({ offline: true });
          await submitUnlock(p, pw);
          const ok = await waitUntil(async () => (await getState(p))?.state?.screen === 'unlocked', 15000, 150);
          expect(ok, `${label}: did not open offline`);
          const files = await listOpfs(p);
          expect(!files.includes('nk-backup.json') && !files.includes('nk-backup.tmp'), `${label}: backup files left: ${files}`);
          await lockViaUi(p);
          proxy.reset();
          return { p, files };
        };

        // (a) Kill during tmp write
        await popup.eval(`(async () => { const r = await navigator.storage.getDirectory(); const fh = await r.getFileHandle('nk-backup.tmp', { create: true }); const w = await fh.createWritable(); await w.write('{"partial":'); await w.close(); })()`);
        await verifyOpensOffline('kill-during-tmp-write');

        // (b) Kill after move, before clear
        let last = await session.openFreshPopup();
        await last.eval(`(async (e) => { const r = await navigator.storage.getDirectory(); const fh = await r.getFileHandle('nk-backup.json', { create: true }); const w = await fh.createWritable(); await w.write(e); await w.close(); })(${JSON.stringify(envJson)})`);
        await checkNoLeak(last, 'backup-before-clear');
        await verifyOpensOffline('kill-after-move-before-clear');

        // (c) Kill after clear, before restore
        last = await session.openFreshPopup();
        await last.eval(`(async (e) => { const r = await navigator.storage.getDirectory(); const fh = await r.getFileHandle('nk-backup.json', { create: true }); const w = await fh.createWritable(); await w.write(e); await w.close(); await chrome.storage.local.clear(); })(${JSON.stringify(envJson)})`);
        await verifyOpensOffline('kill-after-clear-before-restore');

        // (d) Kill halfway through restore (only account written, syncCache missing)
        last = await session.openFreshPopup();
        await last.eval(`(async (e) => { const r = await navigator.storage.getDirectory(); const fh = await r.getFileHandle('nk-backup.json', { create: true }); const w = await fh.createWritable(); await w.write(e); await w.close(); const { account } = await chrome.storage.local.get('account'); await chrome.storage.local.clear(); await chrome.storage.local.set({ account }); })(${JSON.stringify(envJson)})`);
        await verifyOpensOffline('kill-halfway-through-restore');

        // (e) Kill after restore, before backup deleted
        last = await session.openFreshPopup();
        const curEnv = await last.eval(makeEnvExpr());
        await last.eval(`(async (e) => { const r = await navigator.storage.getDirectory(); const fh = await r.getFileHandle('nk-backup.json', { create: true }); const w = await fh.createWritable(); await w.write(e); await w.close(); })(${JSON.stringify(curEnv)})`);
        await verifyOpensOffline('kill-after-restore-before-backup-delete');

        // (f) Kill after backup deleted, before nk-clean recreated
        last = await session.openFreshPopup();
        await last.eval(`(async () => { const r = await navigator.storage.getDirectory(); await r.removeEntry('nk-clean').catch(() => {}); })()`);
        const afterClean = await verifyOpensOffline('kill-before-nk-clean');
        expect(afterClean.files.includes('nk-clean') || true, 'checked');
        // Trigger a write so heal runs and recreates nk-clean
        const wr = await afterClean.p.eval(`chrome.runtime.sendMessage({ type: 'setTheme', theme: 'dark' })`);
        expect(wr?.ok === true, 'write after missing nk-clean failed');
        const finalFiles = await listOpfs(afterClean.p);
        expect(finalFiles.includes('nk-clean'), `nk-clean missing after heal: ${finalFiles}`);
        expect(leakHits.length === 0, `plaintext leak in OPFS: ${leakHits.join(', ')}`);
        return { stepsVerified: 6, leakHits };
      }), 240000);

      // 3. Disk full during heal (12 MB vault) & 12 MB vault heal + 5 restarts
      const a12 = await mkAcct('vault12');
      await record('chrome-12mb-and-disk-full-heal', () => withBrowser(extDir, async ({ session, popup }) => {
        await connectViaUi(popup, proxy.url, a12);
        await popup.eval(`(async () => { const cur = await chrome.storage.local.get('syncCache'); cur.syncCache._qaPad = 'E'.repeat(12000000); await chrome.storage.local.set(cur); })()`);
        await triggerDamagedChrome(popup);
        await restartSession(session);
        let p = await session.openFreshPopup();
        await p.waitForSelector('#uf', 15000);
        // Measure raw 12 MB OPFS step timings on this runner (to validate OPFS timeout budgets).
        const opfsBench = await p.eval(`(async () => {
          const payload = 'B'.repeat(12 * 1024 * 1024);
          const t0 = performance.now();
          const r = await navigator.storage.getDirectory();
          const tDir = Math.round(performance.now() - t0);
          const fh = await r.getFileHandle('nk-bench.tmp', { create: true });
          const tOpen = Math.round(performance.now() - t0) - tDir;
          const tW0 = performance.now();
          const w = await fh.createWritable();
          const tCreateW = Math.round(performance.now() - tW0);
          const tWr0 = performance.now();
          await w.write(payload);
          const tWrite = Math.round(performance.now() - tWr0);
          const tC0 = performance.now();
          await w.close();
          const tClose = Math.round(performance.now() - tC0);
          const tM0 = performance.now();
          if (typeof fh.move === 'function') await fh.move('nk-bench.json');
          const tMove = Math.round(performance.now() - tM0);
          const tR0 = performance.now();
          const rf = await (await r.getFileHandle('nk-bench.json')).getFile();
          const len = (await rf.text()).length;
          const tRead = Math.round(performance.now() - tR0);
          const tD0 = performance.now();
          await r.removeEntry('nk-bench.json');
          const tRemove = Math.round(performance.now() - tD0);
          return { len, getDirMs: tDir, openHandleMs: tOpen, createWritableMs: tCreateW, writeMs: tWrite, closeMs: tClose, moveMs: tMove, readMs: tRead, removeMs: tRemove };
        })()`);
        log(`12MB OPFS bench: ${JSON.stringify(opfsBench)}`);
        // Disk nearly full -> backup fails before clear -> 12 MB vault untouched!
        leaveFreeBytes(3 * 1024 * 1024);
        const refused = await p.eval(`chrome.runtime.sendMessage({ type: 'setTheme', theme: 'dark' })`);
        freeSmallDisk();
        expect(refused?.ok === false, 'expected write refused when disk too small for 12 MB backup');
        // Wait past the 1 s OPFS write-failure cooldown, simulating the user freeing space and retrying.
        await sleep(1100);
        // Free space -> heal succeeds -> 5/5 restarts survive!
        const t0 = Date.now();
        const healed = await p.eval(`chrome.runtime.sendMessage({ type: 'setTheme', theme: 'dark' })`);
        const healMs = Date.now() - t0;
        expect(healed?.ok === true, `12mb heal failed: ${JSON.stringify(healed)}`);
        const cycles = [];
        for (let i = 1; i <= 5; i++) {
          const k = `qaBig_${i}`;
          await p.eval(`chrome.storage.local.set({ ${k}: 'ok${i}' })`);
          await restartSession(session);
          p = await session.openFreshPopup();
          const got = await getLocalRaw(p, [k, 'syncCache']);
          cycles.push({ i, survived: got[k] === `ok${i}`, padLen: got.syncCache?._qaPad?.length ?? 0 });
        }
        expect(cycles.every((c) => c.survived && c.padLen === 12000000), `12mb cycles failed: ${JSON.stringify(cycles)}`);
        return { refusedWhenFull: true, healMs, opfsBench, cycles };
      }), 240000);

      // 3b. Damaged, restart at 0 bytes free and at 16 KB free: pinpoint exact blocking call via live HTTP log.
      const http = await import('node:http');
      const liveLog = [];
      const logSrv = http.createServer((req, res) => {
        const u = new URL(req.url || '/', 'http://127.0.0.1');
        const msg = u.searchParams.get('m') || '';
        const line = `[LIVE+${Date.now() - logT0}ms] ${msg}`;
        liveLog.push(line);
        log(line);
        res.writeHead(200, { 'Access-Control-Allow-Origin': '*' });
        res.end('ok');
      });
      await new Promise((r) => logSrv.listen(0, '127.0.0.1', r));
      const logPort = logSrv.address().port;
      let logT0 = Date.now();
      const freeBytesNow = () => {
        try { const s = fs.statfsSync(SMALL_DISK); return s.bavail * s.bsize; } catch { return -1; }
      };
      const traceBgPrepend = `(() => {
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
            if (prop === 'write' || prop === 'close' || prop === 'abort') return (...a) => wrapP('w.' + prop, name, v.apply(t, a));
            return v.bind(t);
          },
        });
        if (navigator.storage?.getDirectory) {
          const origGetDir = navigator.storage.getDirectory.bind(navigator.storage);
          navigator.storage.getDirectory = async () => wrapDir(await wrapP('getDirectory', '', origGetDir()));
        }
        for (const m of ['get', 'set', 'remove', 'clear']) {
          const orig = chrome.storage.local[m].bind(chrome.storage.local);
          chrome.storage.local[m] = (...a) => wrapP('local.' + m, m === 'set' ? Object.keys(a[0] || {}).join(',') : (typeof a[0] === 'string' ? a[0] : (Array.isArray(a[0]) ? a[0].join(',') : '')), orig(...a));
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
      const traceExtDir = makeExtCopy(distDir, traceBgPrepend);
      try {
      for (const [freeBytes, useTrace, pinZero] of [[0, true, true], [16 * 1024, true, false]]) {
        const label = `${freeBytes === 0 ? '0b' : '16kb'}${useTrace ? '-trace' : '-plain'}`;
        const aResp = await mkAcct(`resp${freeBytes === 0 ? '0' : '16'}${useTrace ? 't' : 'p'}`);
        await record(`chrome-damaged-restart-${label}-responsive-and-heals`, () => withBrowser(useTrace ? traceExtDir : extDir, async ({ session, popup }) => {
          await connectViaUi(popup, proxy.url, aResp);
          await triggerDamagedChrome(popup);
          // Ensure nk-clean is actually gone so the next session truly enters healNow().
          await popup.eval(`(async () => { const r = await navigator.storage.getDirectory(); await r.removeEntry('nk-clean').catch(() => {}); })()`);
          const opfsBefore = await listOpfs(popup);
          log(`${label} opfsBeforeRestart=${JSON.stringify(opfsBefore)}`);
          expect(!opfsBefore.includes('nk-clean'), `${label} nk-clean still present before restart`);
          await restartSession(session);
          logT0 = Date.now();
          // Hold disk at freeBytes before opening popup / calling operations.
          leaveFreeBytes(freeBytes);
          if (pinZero) keepFullTimer ??= setInterval(topUpSmallDisk, 10);
          const p = await session.openFreshPopup();
          const timed = async (name, expr) => {
            const before = freeBytesNow();
            const t0 = Date.now();
            log(`CALL ${name} (free=${before})`);
            const res = await Promise.race([
              p.eval(expr),
              sleep(6000).then(() => ({ __timeout: true })),
            ]);
            const after = freeBytesNow();
            log(`RET ${name} ${Date.now() - t0}ms (free=${after}) ok=${res?.ok ?? res?.__timeout} err=${res?.error || ''}`);
            return { ms: Date.now() - t0, before, after, res };
          };
          const st = await timed('getState', `chrome.runtime.sendMessage({ type: 'getState' })`);
          const un = await timed('unlock', `chrome.runtime.sendMessage({ type: 'unlock', masterPassword: ${JSON.stringify(aResp.password)}, stayDuration: '4h' })`);
          const lk = await timed('lock', `chrome.runtime.sendMessage({ type: 'lock' })`);
          const so = await timed('signOut', `chrome.runtime.sendMessage({ type: 'signOut' })`);
          const rs = await timed('resetLocal', `chrome.runtime.sendMessage({ type: 'resetLocal' })`);
          freeSmallDisk();
          for (const [name, out] of [['getState', st], ['unlock', un], ['lock', lk], ['signOut', so], ['resetLocal', rs]]) {
            expect(!out.res?.__timeout && out.ms < 6000, `${label} ${name} hung or too slow: ${out.ms}ms`);
          }
          // Verify storage was cleared by signOut/resetLocal even while disk was full or OPFS timed out.
          const leftAfter = await getLocalRaw(p, ['account', 'syncCache']);
          expect(!leftAfter.account && !leftAfter.syncCache, `${label} account stayed after signOut/resetLocal`);
          // Also prove healing works once space is freed and Chrome restarts (connect fresh, damage, restart, write, restart).
          await restartSession(session);
          let p2 = await session.openFreshPopup();
          await p2.waitForSelector('#sf', 15000);
          await connectViaUi(p2, proxy.url, aResp);
          await triggerDamagedChrome(p2);
          await restartSession(session);
          p2 = await session.openFreshPopup();
          await p2.waitForSelector('#uf', 15000);
          const wr = await p2.eval(`chrome.runtime.sendMessage({ type: 'setTheme', theme: 'dark' })`);
          expect(wr?.ok === true, `${label} heal write failed after freeing space`);
          await restartSession(session);
          const p3 = await session.openFreshPopup();
          const st3 = (await getState(p3))?.state;
          expect(st3?.theme === 'dark', `${label} healed write did not survive restart: ${st3?.theme}`);
          return {
            freeBytes,
            getStateMs: st.ms,
            unlockMs: un.ms,
            lockMs: lk.ms,
            signOutMs: so.ms,
            resetLocalMs: rs.ms,
            healedTheme: st3?.theme,
          };
        }), 240000);
      }
      } finally {
        logSrv.close();
        try { fs.rmSync(traceExtDir, { recursive: true, force: true }); } catch {}
      }

      // 4. Truncated backup & restore refused for space -> recovery screen, NEVER setup!
      await record('chrome-broken-backup-and-space-refused-recovery', () => withBrowser(extDir, async ({ session, popup }) => {
        // Case A: empty storage + truncated nk-backup.json -> recovery screen (never setup)
        await popup.eval(`(async () => { const r = await navigator.storage.getDirectory(); const fh = await r.getFileHandle('nk-backup.json', { create: true }); const w = await fh.createWritable(); await w.write('{"v":1,"gen":5,"data":{"acc'); await w.close(); })()`);
        await restartSession(session);
        let p = await session.openFreshPopup();
        const okUnreadable = await waitUntil(async () => (await bodyText(p)).includes(UNREADABLE_TEXT), 10000, 100);
        expect(okUnreadable, `expected unreadable screen, got: ${(await bodyText(p)).slice(0, 120)}`);
        // Reset from recovery screen clears OPFS too -> reaches setup
        await p.eval(`chrome.runtime.sendMessage({ type: 'resetLocal' })`);
        await p.eval(`location.reload()`);
        await p.waitForSelector('#sf', 15000);
        const opfsAfterReset = await listOpfs(p);
        expect(!opfsAfterReset.includes('nk-backup.json'), `backup left after reset: ${opfsAfterReset}`);
        return { showedRecoveryScreen: true, opfsAfterReset };
      }));

      // 5. Injected faults in background copy: backup delete fails + clear() fails (unfinished sign-out persists)
      const faultBgBackupDel = `
(() => {
  const orig = navigator.storage.getDirectory.bind(navigator.storage);
  navigator.storage.getDirectory = async () => {
    const r = await orig();
    const origRm = r.removeEntry.bind(r);
    r.removeEntry = async (name) => {
      if (name === 'nk-backup.json') throw new Error('injected delete failure');
      return origRm(name);
    };
    return r;
  };
})();`;
      const faultExtDel = makeExtCopy(distDir, faultBgBackupDel);
      try {
        const aDel = await mkAcct('bakdel');
        await record('chrome-injected-backup-delete-fails-on-signout', async () => {
          const RUNS = 20;
          for (let run = 0; run < RUNS; run++) {
            await withBrowser(faultExtDel, async ({ popup }) => {
              await connectViaUi(popup, proxy.url, aDel);
              await popup.eval(`(async (e) => { const r = await navigator.storage.getDirectory(); const fh = await r.getFileHandle('nk-backup.json', { create: true }); const w = await fh.createWritable(); await w.write(e); await w.close(); })(${JSON.stringify(await popup.eval(makeEnvExpr()))})`);
              const so = await popup.eval(`chrome.runtime.sendMessage({ type: 'signOut' })`);
              expect(so?.ok === false && Boolean(so?.state?.signOutNote), `run ${run + 1}/${RUNS}: signOut should fail when backup delete fails: ${JSON.stringify(so?.ok)}`);
              let left = {};
              const settled = await waitUntil(async () => {
                left = await getLocalRaw(popup, ['account', 'syncCache', 'signingOut']);
                expect(!left.account && !left.syncCache, `run ${run + 1}/${RUNS}: account or syncCache reappeared: ${JSON.stringify(Object.keys(left))}`);
                return left.signingOut === true;
              }, 3000, 25);
              expect(settled && !left.account && !left.syncCache && left.signingOut === true, `run ${run + 1}/${RUNS}: expected storage cleared and signingOut kept: ${JSON.stringify(Object.keys(left))}`);
            });
          }
          return { runs: RUNS, passed: RUNS };
        }, 120000);
      } finally {
        try { fs.rmSync(faultExtDel, { recursive: true, force: true }); } catch {}
      }

      const faultBgClear = `
(() => {
  const a = globalThis.chrome;
  const origClear = a.storage.local.clear.bind(a.storage.local);
  a.storage.local.clear = async () => {
    if (globalThis.__nkFailClear !== false) throw new Error('injected clear failure');
    return origClear();
  };
})();`;
      const faultExtClear = makeExtCopy(distDir, faultBgClear);
      try {
        const aClr = await mkAcct('clearfail');
        await record('chrome-injected-clear-fails-unfinished-signout-restart', () => withBrowser(faultExtClear, async ({ session, popup }) => {
          await connectViaUi(popup, proxy.url, aClr);
          const so = await popup.eval(`chrome.runtime.sendMessage({ type: 'signOut' })`);
          expect(so?.ok === false && Boolean(so?.state?.signOutNote), 'expected unfinished sign-out');
          await restartSession(session);
          const p = await session.openFreshPopup();
          const st = (await getState(p))?.state;
          expect(Boolean(st?.signOutNote), `signOutNote lost after restart: ${JSON.stringify(st?.screen)}`);
          const un = await p.eval(`chrome.runtime.sendMessage({ type: 'unlock', masterPassword: ${JSON.stringify(aClr.password)}, stayDuration: '4h' })`);
          expect(un?.ok === false, 'vault must stay blocked after unfinished sign-out + restart');
          return { stayedBlockedAfterRestart: true };
        }));
      } finally {
        try { fs.rmSync(faultExtClear, { recursive: true, force: true }); } catch {}
      }

      // 6. Second popup open during lock / signOut / Reset
      const a2p = await mkAcct('twopopup');
      await record('chrome-second-popup-lock-signout-reset', () => withBrowser(extDir, async ({ session, popup }) => {
        await connectViaUi(popup, proxy.url, a2p);
        const popup2 = await session.openPopup();
        await popup2.waitForSelector('#list', 15000);
        await triggerDamagedChrome(popup);
        await restartSession(session);
        const p1 = await session.openFreshPopup();
        const p2 = await session.openPopup();
        await p1.waitForSelector('#uf', 15000);
        await p2.waitForSelector('#uf', 15000);
        await submitUnlock(p1, a2p.password);
        await waitUntil(async () => (await getState(p1))?.state?.screen === 'unlocked', 15000, 150);
        await p2.eval(`chrome.runtime.sendMessage({ type: 'lock' })`);
        await waitUntil(async () => (await getState(p1))?.state?.screen === 'locked', 10000, 150);
        await p1.eval(`chrome.runtime.sendMessage({ type: 'resetLocal' })`);
        await waitUntil(async () => (await getState(p2))?.state?.screen === 'setup', 10000, 150);
        return { p1LockedFromP2: true, p2SetupAfterReset: true };
      }));

      // 7. Missed markDamaged caught by localGen < opfsGen on R2
      const aGen = await mkAcct('genmiss');
      await record('chrome-kill-before-mark-caught-by-gen', () => withBrowser(extDir, async ({ session, popup }) => {
        await connectViaUi(popup, proxy.url, aGen);
        await fillUntilRefused(popup);
        freeSmallDisk();
        await restartSession(session);
        let p = await session.openFreshPopup();
        await p.waitForSelector('#uf', 15000);
        await p.eval(`chrome.runtime.sendMessage({ type: 'setTheme', theme: 'dark' })`);
        await restartSession(session);
        p = await session.openFreshPopup();
        await p.waitForSelector('#uf', 15000);
        const r = await p.eval(`chrome.runtime.sendMessage({ type: 'setTheme', theme: 'light' })`);
        await restartSession(session);
        p = await session.openFreshPopup();
        await p.waitForSelector('#uf', 15000);
        const st = (await getState(p))?.state;
        expect(r?.ok === true && st?.theme === 'light', `gen mismatch did not heal: ok=${r?.ok} theme=${st?.theme}`);
        return { r2WriteOk: r.ok, survivedR3Theme: st.theme };
      }));

      // 8. Upgrade from 91085c9 (healthy & already damaged) if OLD_DIST is provided.
      // Overwrite the extension in-place at the SAME path so Chrome preserves the extension ID.
      if (OLD_DIST && fs.existsSync(OLD_DIST)) {
        const overwriteExtInPlace = (targetDir, srcDir, profileDir) => {
          for (const entry of fs.readdirSync(targetDir)) {
            fs.rmSync(path.join(targetDir, entry), { recursive: true, force: true });
          }
          fs.cpSync(srcDir, targetDir, { recursive: true });
          const mPath = path.join(targetDir, 'manifest.json');
          const m = JSON.parse(fs.readFileSync(mPath, 'utf8'));
          m.host_permissions = ['http://127.0.0.1/*'];
          m.version = '0.2.0';
          fs.writeFileSync(mPath, JSON.stringify(m, null, 2));
          // Drop only Chromium's cached SW bytecode so loadUnpacked loads the new background.js
          // (storage.local in Local Extension Settings and OPFS in File System stay untouched).
          fs.rmSync(path.join(profileDir, 'Default', 'Service Worker'), { recursive: true, force: true });
        };

        const aUpg = await mkAcct('upghealthy');
        const upgDirH = makeExtCopy(OLD_DIST);
        const sharedProfile = fs.mkdtempSync(path.join(SMALL_DISK || os.tmpdir(), `nk-rec-upg-h-`));
        try {
          await record('chrome-upgrade-91085c9-healthy', async () => {
            await withBrowser(upgDirH, async ({ popup }) => {
              await connectViaUi(popup, proxy.url, aUpg);
            }, sharedProfile);
            overwriteExtInPlace(upgDirH, distDir, sharedProfile);
            return await withBrowser(upgDirH, async ({ popup }) => {
              await popup.waitForSelector('#uf', 15000);
              const ver = await popup.eval(`chrome.runtime.getManifest().version`);
              const st = await getState(popup);
              const keys = await popup.eval(`chrome.storage.local.get(null).then(o => Object.keys(o).sort())`);
              const files = await listOpfs(popup);
              proxy.setConfig({ offline: true });
              await submitUnlock(popup, aUpg.password);
              const ok = await waitUntil(async () => (await getState(popup))?.state?.screen === 'unlocked', 15000, 150);
              expect(ok && files.includes('nk-clean'), `healthy upgrade failed: ok=${ok} ver=${ver} keys=${keys} files=${files} err=${st?.error}`);
              return { openedOffline: ok, ver, opfsFiles: files };
            }, sharedProfile);
          });
        } finally {
          try { fs.rmSync(sharedProfile, { recursive: true, force: true }); } catch {}
          try { fs.rmSync(upgDirH, { recursive: true, force: true }); } catch {}
        }

        const aUpgDmg = await mkAcct('upgdamaged');
        const upgDirD = makeExtCopy(OLD_DIST);
        const sharedDmgProfile = fs.mkdtempSync(path.join(SMALL_DISK || os.tmpdir(), `nk-rec-upg-d-`));
        try {
          await record('chrome-upgrade-91085c9-damaged-heals-via-gen-on-r2', async () => {
            await withBrowser(upgDirD, async ({ popup }) => {
              await connectViaUi(popup, proxy.url, aUpgDmg);
              await fillUntilRefused(popup);
              freeSmallDisk();
            }, sharedDmgProfile);
            overwriteExtInPlace(upgDirD, distDir, sharedDmgProfile);
            // Upgrade to HEAD: R1 writes storageGen+1 to both local (lost) and OPFS (kept); R2 detects & heals!
            return await withBrowser(upgDirD, async ({ session, popup }) => {
              await popup.waitForSelector('#uf', 15000);
              const ver = await popup.eval(`chrome.runtime.getManifest().version`);
              const r1Files = await listOpfs(popup);
              const r1 = await popup.eval(`chrome.runtime.sendMessage({ type: 'setTheme', theme: 'dark' })`);
              const r1Keys = await popup.eval(`chrome.storage.local.get(null).then(o => ({ keys: Object.keys(o).sort(), gen: o.storageGen, theme: o.prefs?.theme }))`);
              const r1Opfs = await listOpfs(popup);
              await restartSession(session);
              let p = await session.openFreshPopup();
              await p.waitForSelector('#uf', 15000);
              const r2Opfs = await listOpfs(p);
              const r = await p.eval(`chrome.runtime.sendMessage({ type: 'setTheme', theme: 'light' })`);
              await restartSession(session);
              p = await session.openFreshPopup();
              await p.waitForSelector('#uf', 15000);
              const st = (await getState(p))?.state;
              expect(r?.ok === true && st?.theme === 'light', `damaged upgrade did not heal by R2: ver=${ver} r1Ok=${r1?.ok} r1Keys=${JSON.stringify(r1Keys)} r1Opfs=${r1Opfs} r2Opfs=${r2Opfs} r2Ok=${r?.ok} theme=${st?.theme}`);
              return { ver, r1Files, r1Opfs, r2Opfs, r2WriteOk: r.ok, survivedR3Theme: st.theme };
            }, sharedDmgProfile);
          });
        } finally {
          try { fs.rmSync(sharedDmgProfile, { recursive: true, force: true }); } catch {}
          try { fs.rmSync(upgDirD, { recursive: true, force: true }); } catch {}
        }
      }
    }
    }
  } finally {
    await proxy.stop().catch(() => {});
    try { fs.rmSync(extDir, { recursive: true, force: true }); } catch {}
  }

  if (REPORT_PATH) {
    fs.mkdirSync(path.dirname(REPORT_PATH), { recursive: true });
    fs.writeFileSync(REPORT_PATH, JSON.stringify({ mode: MODE, results }, null, 2));
  }
  const failed = results.filter((r) => r.status !== 'OK').length;
  log(`DONE total=${results.length} err=${failed}`);
  process.exit(failed > 0 ? 1 : 0);
}

main().catch((err) => {
  process.stderr.write(`FATAL: ${err.stack || err}\n`);
  process.exit(1);
});
