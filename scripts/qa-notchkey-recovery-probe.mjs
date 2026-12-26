/**
 * End-to-end proof of Part A (clear-based sign-out/switch) + Part B (OPFS sentinel +
 * atomic backup/clear/restore) against real Chrome, real Firefox, and real Vaultwarden 1.38.0.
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
const MODE = arg('--mode', 'chrome');
const IS_FIREFOX = MODE === 'firefox';
const VW_URL = (process.env.VAULTWARDEN_URL || 'http://127.0.0.1:18080').replace(/\/+$/, '');
const SMALL_DISK = process.env.SMALL_DISK || '';
const REPORT_PATH = arg('--report', '');
const PROXY_PORT = 19182;
const DISABLED_TEXT = 'This account is disabled. Contact whoever runs your server.';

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
  process.stdout.write(`[PROTO-${MODE}] ${msg}\n`);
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
  const target = Math.max(0, avail - freeBytes);
  fillDiskChunk(path.join(SMALL_DISK, 'qa-filler-cap'), target);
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

// Damage Chrome storage.local AND mark damaged the exact way SaveError does (by deleting nk-clean).
async function triggerDamagedChrome(page) {
  await fillUntilRefused(page);
  // Trigger a real notchkey save attempt so the controller's markDamaged() runs on full disk!
  await page.eval(`(globalThis.browser ?? globalThis.chrome).runtime.sendMessage({ type: 'setTheme', theme: 'dark' }).catch(() => null)`);
  freeSmallDisk();
}

function makeNotchkeyExtCopy(srcDir) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), `nk-proto-ext-${MODE}-`));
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
  const bundlePath = path.join(outDir, `qa-proto-crypto-${MODE}.mjs`);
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
    body: JSON.stringify({ email, name: 'QA Proto', receiveMarketingEmails: false }),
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
      name: 'QA Proto',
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
async function submitUnlock(page, password) {
  await page.wait(`Boolean(document.querySelector('#uf')) && !document.querySelector('#uf button[type=submit]')?.disabled`, 10000);
  await page.fill('#mp', password);
  await page.click('#uf button[type=submit]');
  await waitUntil(() => page.eval(`!document.querySelector('#uf') || !document.querySelector('#uf button[type=submit]')?.disabled`), 20000, 80);
}

async function withBrowser(extDir, fn) {
  const profileDir = fs.mkdtempSync(path.join(SMALL_DISK || os.tmpdir(), `nk-proto-${MODE}-`));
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

async function main() {
  await waitForServer(VW_URL, 60000);
  const proxy = new FaultProxy({ listenPort: PROXY_PORT, targetBase: VW_URL });
  await proxy.start();
  const app = await buildCryptoBundle();
  const extDir = makeNotchkeyExtCopy(path.join(ROOT, 'dist', IS_FIREFOX ? 'firefox' : 'chrome'));
  const tag = `${MODE}.${Date.now().toString(36)}`;
  const mkAcct = (n) => createOneAccount(app, {
    email: `qa.proto.${n}.${tag}@example.test`,
    password: `QaProto-${n}-Pw-2026!`,
    items: [{ name: `ProtoItem ${n} One`, username: `u.${n}@example.test`, password: `Ip-${n}!`, uri: `https://p-${n}.example.test` }],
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
    // 1. Sign out (Part A: always clear())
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
      const t0 = Date.now();
      await p.click('[data-act=signOut]');
      await p.waitForSelector('#sf', 15000);
      const signOutMs = Date.now() - t0;
      await restartSession(session);
      p = await session.openFreshPopup();
      await p.waitForSelector('#sf', 15000);
      const st = (await getState(p))?.state;
      const r2 = await getLocalRaw(p, ['account', 'syncCache', 'lockReason']);
      expect(st?.screen === 'setup' && !r2.account && !r2.syncCache, `signout leaked back: ${JSON.stringify({ screen: st?.screen, keys: Object.keys(r2) })}`);
      return { screen: st.screen, backKeys: Object.keys(r2), signOutMs };
    }));

    // 2. Switch account (Part A: always clear())
    const a2 = await mkAcct('switch');
    await record('p2-switch-account', () => withBrowser(extDir, async ({ session, popup }) => {
      await connectViaUi(popup, proxy.url, a2);
      await lockViaUi(popup);
      if (!IS_FIREFOX) await triggerDamagedChrome(popup);
      await restartSession(session);
      let p = await session.openFreshPopup();
      await p.waitForSelector('[data-act=switchAccount]', 15000);
      await p.click('[data-act=switchAccount]');
      await p.waitForSelector('#sf', 15000);
      await restartSession(session);
      p = await session.openFreshPopup();
      await p.waitForSelector('#sf', 15000);
      const st = (await getState(p))?.state;
      const r2 = await getLocalRaw(p, ['account', 'syncCache', 'lockReason']);
      expect(st?.screen === 'setup' && !r2.account && !r2.syncCache, `switch leaked back: ${JSON.stringify({ screen: st?.screen, keys: Object.keys(r2) })}`);
      return { screen: st.screen, backKeys: Object.keys(r2) };
    }));

    // 3. Disabled account stays shut offline after restart
    const a3 = await mkAcct('disabled');
    await record('p3-really-disabled-offline', () => withBrowser(extDir, async ({ session, popup }) => {
      await connectViaUi(popup, proxy.url, a3);
      await lockViaUi(popup);
      if (!IS_FIREFOX) await triggerDamagedChrome(popup);
      await restartSession(session);
      let p = await session.openFreshPopup();
      await p.waitForSelector('#uf', 15000);
      await adminUser(VW_URL, a3.email, 'disable');
      // 1st unlock sees invalid_grant on refresh -> password sign-in gets disabled -> locks with disabled -> heals & persists!
      await submitUnlock(p, a3.password);
      const gotDisabled = await waitUntil(async () => (await getLocalRaw(p, ['lockReason'])).lockReason?.kind === 'disabled', 10000, 100);
      const persistedAfterR1 = (await getLocalRaw(p, ['lockReason'])).lockReason?.kind ?? null;
      await restartSession(session);
      p = await session.openFreshPopup();
      await p.waitForSelector('#uf', 15000);
      proxy.setConfig({ offline: true });
      await submitUnlock(p, a3.password);
      const st = (await getState(p))?.state;
      const txt = await bodyText(p);
      expect(st?.screen === 'locked' && st?.lockReason?.kind === 'disabled', `disabled opened offline! gotDisabled=${gotDisabled} persistedAfterR1=${persistedAfterR1} screen=${st?.screen} reason=${st?.lockReason?.kind}`);
      return { gotDisabled, persistedAfterR1, screen: st.screen, lockReason: st.lockReason.kind, hasDisabledText: txt.includes(DISABLED_TEXT) || txt.includes('disabled') };
    }));

    // 4a. Sync new login survives R2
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
      expect(count === 2 && hasNew, `new login lost after R2: count=${count} hasNew=${hasNew}`);
      return { count, hasNew };
    }));

    // 4b. Changed master password survives R2
    const a4b = await mkAcct('pwchg');
    await record('p4b-password-changed', () => withBrowser(extDir, async ({ session, popup }) => {
      await connectViaUi(popup, proxy.url, a4b);
      if (!IS_FIREFOX) await triggerDamagedChrome(popup);
      await restartSession(session);
      let p = await session.openFreshPopup();
      await p.waitForSelector('#uf', 15000);
      const newPw = 'QaProto-NewChanged-2026!';
      await changeMasterPassword(app, VW_URL, a4b, newPw);
      await submitUnlock(p, newPw);
      const openedNew = await waitUntil(async () => (await getState(p))?.state?.screen === 'unlocked', 20000, 150);
      expect(openedNew, 'did not open with new password');
      await restartSession(session);
      p = await session.openFreshPopup();
      await p.waitForSelector('#uf', 15000);
      proxy.setConfig({ offline: true });
      await submitUnlock(p, a4b.password);
      const oldOpened = (await getState(p))?.state?.screen === 'unlocked';
      if (oldOpened) await lockViaUi(p);
      await submitUnlock(p, newPw);
      const newOpened = (await getState(p))?.state?.screen === 'unlocked';
      expect(!oldOpened && newOpened, `password rollback: oldOpened=${oldOpened} newOpened=${newOpened}`);
      return { oldOpened, newOpened };
    }));

    // 5. Five consecutive write + restart cycles after heal
    const a5 = await mkAcct('five');
    await record('p5-five-restarts', () => withBrowser(extDir, async ({ session, popup }) => {
      await connectViaUi(popup, proxy.url, a5);
      if (!IS_FIREFOX) await triggerDamagedChrome(popup);
      await restartSession(session);
      let p = await session.openFreshPopup();
      await p.waitForSelector('#uf', 15000);
      // Trigger a real notchkey write (unlock -> sync triggers heal before write on Chrome).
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
      expect(cycles.every((c) => c.survived), `not all 5 survived: ${JSON.stringify(cycles)}`);
      return { cycles };
    }));

    if (!IS_FIREFOX) {
      // 6. Chrome: SIGKILL during healing (after OPFS backup + clear, before restore)
      const a6 = await mkAcct('killheal');
      await record('p-kill-during-heal', () => withBrowser(extDir, async ({ session, popup }) => {
        await connectViaUi(popup, proxy.url, a6);
        await triggerDamagedChrome(popup);
        await restartSession(session);
        let p = await session.openFreshPopup();
        await p.waitForSelector('#uf', 15000);
        // Simulate crash mid-heal: backup real encrypted storage to nk-backup.json, clear local, SIGKILL.
        await p.eval(`(async () => {
          const all = await chrome.storage.local.get(null);
          const root = await navigator.storage.getDirectory();
          const tmp = await root.getFileHandle('nk-backup.tmp', { create: true });
          const w = await tmp.createWritable();
          await w.write(JSON.stringify(all));
          await w.close();
          await tmp.move('nk-backup.json');
          await chrome.storage.local.clear();
        })()`);
        await restartSession(session, true);
        p = await session.openFreshPopup();
        await p.waitForSelector('#uf', 15000);
        proxy.setConfig({ offline: true });
        await submitUnlock(p, a6.password);
        const ok = await waitUntil(async () => (await getState(p))?.state?.screen === 'unlocked', 15000, 150);
        const rows = await p.eval(`document.querySelectorAll('#list .row').length`);
        expect(ok && rows === 1, `kill-during-heal failed to restore vault: ok=${ok} rows=${rows}`);
        return { restoredAndOpenedOffline: ok, rows };
      }));

      // 7. Chrome: disk nearly full during healing (12 MB vault + <3 MB free) -> backup fails before clear, vault intact
      const a7 = await mkAcct('diskheal');
      await record('p-disk-full-during-heal', () => withBrowser(extDir, async ({ session, popup }) => {
        await connectViaUi(popup, proxy.url, a7);
        // Grow syncCache to ~12 MB with encrypted-shaped dummy field (same key structure).
        await popup.eval(`(async () => {
          const cur = await chrome.storage.local.get('syncCache');
          cur.syncCache._qaPad = 'E'.repeat(12000000);
          await chrome.storage.local.set(cur);
        })()`);
        await triggerDamagedChrome(popup);
        await restartSession(session);
        let p = await session.openFreshPopup();
        await p.waitForSelector('#uf', 15000);
        leaveFreeBytes(3 * 1024 * 1024);
        // Attempt a write (theme change) which triggers healNow() -> backup fails -> must NOT clear!
        const res = await p.eval(`chrome.runtime.sendMessage({ type: 'setTheme', theme: 'dark' })`);
        freeSmallDisk();
        await restartSession(session);
        p = await session.openFreshPopup();
        await p.waitForSelector('#uf', 15000);
        const after = await getLocalRaw(p, ['account', 'syncCache']);
        const intact = Boolean(after.account) && (after.syncCache?._qaPad?.length ?? 0) === 12000000;
        expect(intact && res?.ok === false, `disk-full-during-heal failed: ok=${res?.ok} intact=${intact}`);
        return { writeRefused: res?.ok === false, vaultIntact12Mb: intact };
      }));

      // 8. Chrome: 12 MB vault heals cleanly and survives 5 restarts
      const a8 = await mkAcct('vault12');
      await record('p-12mb-vault', () => withBrowser(extDir, async ({ session, popup }) => {
        await connectViaUi(popup, proxy.url, a8);
        await popup.eval(`(async () => {
          const cur = await chrome.storage.local.get('syncCache');
          cur.syncCache._qaPad = 'E'.repeat(12000000);
          await chrome.storage.local.set(cur);
        })()`);
        await triggerDamagedChrome(popup);
        await restartSession(session);
        let p = await session.openFreshPopup();
        await p.waitForSelector('#uf', 15000);
        const t0 = Date.now();
        // Trigger heal via theme write before unlock (so sync doesn't overwrite _qaPad).
        const r = await p.eval(`chrome.runtime.sendMessage({ type: 'setTheme', theme: 'dark' })`);
        const healMs = Date.now() - t0;
        expect(r?.ok === true, `12mb heal failed: ${JSON.stringify(r)}`);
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
        return { healMs, cycles };
      }), 240000);

      // 9. Chrome: missed markDamaged() (SIGKILL in R0) still caught on R2 by localGen < opfsGen!
      const a9 = await mkAcct('genmiss');
      await record('p-kill-before-mark-caught-by-gen', () => withBrowser(extDir, async ({ session, popup }) => {
        await connectViaUi(popup, proxy.url, a9);
        // Directly fill disk WITHOUT calling notchkey setTheme (simulates SIGKILL before markDamaged).
        await fillUntilRefused(popup);
        freeSmallDisk();
        await restartSession(session);
        let p = await session.openFreshPopup();
        await p.waitForSelector('#uf', 15000);
        // R1: theme change writes storageGen+1 to both storage.local (lost on R2) and OPFS (survives R2).
        await p.eval(`chrome.runtime.sendMessage({ type: 'setTheme', theme: 'dark' })`);
        await restartSession(session);
        p = await session.openFreshPopup();
        await p.waitForSelector('#uf', 15000);
        // R2: checkNeedsHeal sees localGen < opfsGen! Next write triggers heal!
        const r = await p.eval(`chrome.runtime.sendMessage({ type: 'setTheme', theme: 'light' })`);
        await restartSession(session);
        p = await session.openFreshPopup();
        await p.waitForSelector('#uf', 15000);
        const st = (await getState(p))?.state;
        expect(r?.ok === true && st?.theme === 'light', `gen mismatch did not heal on R2: ok=${r?.ok} theme=${st?.theme}`);
        return { r2WriteOk: r.ok, survivedR3Theme: st.theme };
      }));

      // 10. Chrome: lock and getState latency when damaged
      const a10 = await mkAcct('latency');
      await record('p-lock-getstate-latency', () => withBrowser(extDir, async ({ session, popup }) => {
        await connectViaUi(popup, proxy.url, a10);
        await triggerDamagedChrome(popup);
        await restartSession(session);
        let p = await session.openFreshPopup();
        await p.waitForSelector('#uf', 15000);
        const tGet = Date.now();
        await getState(p);
        const getStateMs = Date.now() - tGet;
        await submitUnlock(p, a10.password);
        await waitUntil(async () => (await getState(p))?.state?.screen === 'unlocked', 15000, 150);
        // Re-damage and test lock speed while damaged
        await triggerDamagedChrome(p);
        const tLock = Date.now();
        const lockRes = await p.eval(`chrome.runtime.sendMessage({ type: 'lock' })`);
        const lockMs = Date.now() - tLock;
        expect(lockRes?.state?.screen === 'locked', 'lock did not lock immediately');
        return { getStateMs, lockMs, screen: lockRes.state.screen };
      }));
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
